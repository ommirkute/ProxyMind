//! Import of a project file by rebuild (ADR-0023 step 6, threat model F-24). Server scope: a **server administrator** with
//! a fresh sign-in, a person (never a token), uploads a project file (or a sealed one with its passphrase) and names the
//! first owner. The file is **never opened as a project**: `pm_service::import_project_file` reads it in quarantine and
//! writes a new file, with a new project id, from validated values (see `pm_store::import`).
//!
//! * `POST /projects/import?name=..&owner=..&max_bytes=..`: the body is the file, streamed to `incoming/` (0600) and
//!   hashed as it arrives, never held in memory; more than `max_import_bytes` (2 GiB by default) is refused as soon as
//!   it is known. A sealed file (`.pmlock`) needs its passphrase in the `X-ProxyMind-Passphrase` header (a header,
//!   because the body is the file); it is held in a [`Passphrase`] for the one key derivation, which runs inside a hashing
//!   slot, and is in no log line, audit record or error.
//! * **The catalogue row is the state machine.** The project is `importing` from before the first byte of its file is
//!   written until the rebuilt file is complete, checked and has its first chain record; then `active` with the named
//!   owner as its member, in one transaction. A stop in between leaves an `importing` row, and the next start removes it
//!   and its directory (`Lifecycle::settle_imports`); `incoming/` is swept at start as well.
//! * **Safe mode.** The rebuilt project has no trust record: it opens in safe mode until an owner confirms its settings
//!   (F-2). What the rebuild dropped, switched off or reset is in the answer (and in the project's first chain record).
//! * One import at a time on the server.

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use futures_util::StreamExt;
use pm_accounts::{AccountError, Accounts, HostLimits, KeyPurpose, Project};
use pm_service::access::Perm;
use pm_service::pm_policy::audit::{AuditContext, Entry, HmacKey, next_record_v2};
use pm_service::pm_store::{ImportError, RebuildLimits, RebuildReport, Store};
use pm_service::{ProjectImportOptions, import_project_file, imported_record_detail};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::AppState;
use crate::auth_api::{AuthError, AuthResult, fresh, reply, server, signed_in};
use crate::host::{Passphrase, private_dir, random_id};
use crate::lifecycle_api::{AdminProjectView, admin_view_of, failed, host};
use crate::server_mode::Me;

/// The header that carries the passphrase of a sealed file.
pub const PASSPHRASE_HEADER: &str = "x-proxymind-passphrase";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectImportQuery {
    /// The new project's display name (1 to 120 characters).
    pub name: String,
    /// The username of the first owner; the administrator who imports it when left out.
    pub owner: Option<String>,
    /// The new project's storage quota in bytes; the server's default (10 GiB) when left out.
    pub max_bytes: Option<i64>,
}

/// What the rebuild left out, switched off or reset, for the person who imported the file.
#[derive(Serialize, JsonSchema)]
pub(crate) struct ImportSummaryView {
    /// The `project_id` the file said it had (recorded only; the project has a new one). `null` when it said none or
    /// something that is not an id.
    pub original_project_id: Option<String>,
    /// The schema version of the file.
    pub source_schema: usize,
    pub exchanges: u64,
    /// Records of the file's own audit log, kept whole as a read-only segment.
    pub audit_records: u64,
    pub imported_audit_segment: i64,
    /// Settings that were not copied, each with why.
    pub dropped_settings: Vec<String>,
    /// What was copied but switched off or reset.
    pub inert: Vec<String>,
    /// Tables left out on purpose, each with why.
    pub skipped: Vec<String>,
    pub unreferenced_blobs: u64,
    pub bytes: u64,
    /// Always true: the project opens in safe mode until an owner confirms it.
    pub safe_mode: bool,
}

#[derive(Serialize, JsonSchema)]
pub(crate) struct ProjectImportedView {
    pub project: AdminProjectView,
    pub import: ImportSummaryView,
}

fn summary(r: &RebuildReport) -> ImportSummaryView {
    ImportSummaryView {
        original_project_id: r.original_project_id.clone(),
        source_schema: r.source_version,
        exchanges: r.exchanges,
        audit_records: r.audit_records,
        imported_audit_segment: r.segment,
        dropped_settings: r.dropped_settings.clone(),
        inert: r.inert.clone(),
        skipped: r.skipped.clone(),
        unreferenced_blobs: r.unreferenced_blobs,
        bytes: r.bytes,
        safe_mode: true,
    }
}

/// Why an import did not happen.
#[derive(Debug)]
pub enum ImportFailure {
    /// The file is not acceptable (the reason is safe to show).
    Rejected(String),
    PassphraseNeeded,
    NotSealed,
    WrongPassphrase,
    /// The catalogue refused (a missing or disabled owner, a limit).
    Account(AccountError),
    Failed(String),
}

impl std::fmt::Display for ImportFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImportFailure::Rejected(m) => write!(f, "the file was not accepted: {m}"),
            ImportFailure::PassphraseNeeded => f.write_str("the file is sealed: its passphrase is needed"),
            ImportFailure::NotSealed => f.write_str("a passphrase was given but the file is not sealed"),
            ImportFailure::WrongPassphrase => {
                f.write_str("wrong passphrase, or the sealed file was changed or cut short")
            }
            ImportFailure::Account(e) => write!(f, "{e}"),
            ImportFailure::Failed(m) => write!(f, "the import failed: {m}"),
        }
    }
}

impl From<ImportError> for ImportFailure {
    fn from(e: ImportError) -> Self {
        match e {
            ImportError::Rejected(m) => ImportFailure::Rejected(m),
            ImportError::Failed(m) => ImportFailure::Failed(m),
        }
    }
}

/// What an import is given (the API and the console fill the same thing).
pub struct ImportJob<'a> {
    pub accounts: &'a Accounts,
    pub server_home: &'a Path,
    pub limits: &'a HostLimits,
    /// A user id, or `console`.
    pub acting: &'a str,
    pub name: &'a str,
    /// The first owner's user id.
    pub owner: &'a str,
    pub max_bytes: Option<i64>,
    pub passphrase: Option<&'a Passphrase>,
}

/// Where uploads are kept while they are rebuilt: `incoming/` under the server home (0700). A library host with no
/// server home uses a private directory under the system's temporary folder.
pub fn incoming_dir(server_home: &Path) -> PathBuf {
    if server_home.as_os_str().is_empty() {
        std::env::temp_dir().join(format!("proxymind-incoming-{}", std::process::id()))
    } else {
        server_home.join("incoming")
    }
}

/// A file removed when it goes out of scope.
pub(crate) struct Temp(pub PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) fn sha256_hex(path: &Path) -> std::io::Result<String> {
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

fn is_sealed(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 8];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok() && &head == b"PMLOCK1\0"
}

/// The actor id of the importer, as the rebuilt rows name them (`human:<username>`).
fn importer_actor(accounts: &Accounts, acting: &str) -> String {
    let named = accounts.get_user(acting).ok().flatten().map(|u| format!("human:{}", u.username));
    named.filter(|a| pm_service::pm_policy::Actor::parse(a).is_ok()).unwrap_or_else(|| "human:console".to_string())
}

/// Imports the project file `upload` as a new managed project (blocking: a pass over the file, a rebuild, Argon2id for
/// a sealed one). Works without a running host (the console) and with one (the next request finds the project).
pub fn import_managed(job: &ImportJob<'_>, upload: &Path) -> Result<(Project, RebuildReport), ImportFailure> {
    let sha = sha256_hex(upload).map_err(|e| ImportFailure::Failed(e.to_string()))?;
    let id = random_id().map_err(ImportFailure::Failed)?;
    let max_bytes = job.max_bytes.filter(|n| *n > 0).unwrap_or(job.limits.default_max_bytes);
    let sealed = is_sealed(upload);
    match (sealed, job.passphrase) {
        (true, None) => return Err(ImportFailure::PassphraseNeeded),
        (false, Some(_)) => return Err(ImportFailure::NotSealed),
        _ => {}
    }
    let incoming = incoming_dir(job.server_home);
    private_dir(&incoming).map_err(|e| ImportFailure::Failed(e.to_string()))?;
    // The catalogue row first: from here a stop leaves something the next start cleans up.
    job.accounts
        .begin_import_project(job.acting, &id, job.name, job.owner, Some(max_bytes))
        .map_err(ImportFailure::Account)?;
    let dir = job.server_home.join("projects").join(&id);
    let built = rebuild_into(job, upload, &sha, &id, &dir, &incoming, max_bytes);
    match built {
        Ok((report, detail)) => {
            let project =
                job.accounts.finish_import_project(job.acting, &id, job.owner, &detail).map_err(ImportFailure::Account);
            match project {
                Ok(p) => Ok((p, report)),
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&dir);
                    let _ = job.accounts.abort_import_project(&id, "the project could not be activated");
                    Err(e)
                }
            }
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            let why = match &e {
                ImportFailure::Rejected(m) => format!("rejected: {m}"),
                ImportFailure::WrongPassphrase => "wrong passphrase".into(),
                other => other.to_string(),
            };
            let _ = job.accounts.abort_import_project(&id, &why.chars().take(300).collect::<String>());
            Err(e)
        }
    }
}

fn rebuild_into(
    job: &ImportJob<'_>,
    upload: &Path,
    sha: &str,
    id: &str,
    dir: &Path,
    incoming: &Path,
    max_bytes: i64,
) -> Result<(RebuildReport, String), ImportFailure> {
    let io = |e: std::io::Error| ImportFailure::Failed(e.to_string());
    // A sealed file is opened into `incoming/`, never over anything, and removed when this function ends.
    let unsealed;
    let source: &Path = match job.passphrase {
        Some(pass) => {
            let tmp = incoming.join(format!("{id}.unsealed"));
            let _ = std::fs::remove_file(&tmp);
            let opened = (|| -> Result<(), ImportFailure> {
                let mut input = std::io::BufReader::new(std::fs::File::open(upload).map_err(io)?);
                let mut output = std::io::BufWriter::new(pm_service::pm_store::create_private(&tmp).map_err(io)?);
                let r = job
                    .accounts
                    .with_hash_slot(|| pm_vault::open(&mut input, &mut output, pass.expose()))
                    .map_err(ImportFailure::Account)?;
                match r {
                    Ok(_) => {
                        output.into_inner().map_err(|e| ImportFailure::Failed(e.to_string()))?.sync_all().map_err(io)
                    }
                    Err(pm_vault::VaultError::Decrypt) => Err(ImportFailure::WrongPassphrase),
                    Err(pm_vault::VaultError::WeakPassphrase) => Err(ImportFailure::WrongPassphrase),
                    Err(e) => Err(ImportFailure::Rejected(format!("the sealed file does not open: {e}"))),
                }
            })();
            unsealed = Temp(tmp);
            opened?;
            &unsealed.0
        }
        None => upload,
    };
    let home = dir.join("home");
    private_dir(&home).map_err(io)?;
    let file = dir.join("project.pmproj");
    let imported_by = importer_actor(job.accounts, job.acting);
    let options = ProjectImportOptions {
        new_project_id: id.to_string(),
        imported_by: imported_by.clone(),
        source_sha256: sha.to_string(),
        limits: RebuildLimits {
            max_file_bytes: job.limits.max_import_bytes,
            max_dest_bytes: u64::try_from(max_bytes).ok(),
            ..RebuildLimits::default()
        },
    };
    let report = import_project_file(source, &file, &options)?;
    // The first record of the project's own chain, keyed with its own key: who imported what, and what was left out.
    let detail = imported_record_detail(&report, &imported_by, sha);
    let key = HmacKey::new(&job.accounts.server_key().derive_for(KeyPurpose::AuditChain, id))
        .map_err(|e| ImportFailure::Failed(e.to_string()))?;
    {
        let mut store = Store::open(&file).map_err(|e| ImportFailure::Failed(format!("{e:#}")))?;
        let ctx = AuditContext {
            principal_kind: Some(if job.acting == pm_accounts::CONSOLE { "local" } else { "session" }.into()),
            user_id: (job.acting != pm_accounts::CONSOLE).then(|| job.acting.to_string()),
            project_id: Some(id.to_string()),
            ..AuditContext::default()
        };
        let entry = Entry { actor: &imported_by, action: "project_imported", detail: &detail, decision: "allow" };
        let rec = next_record_v2(None, pm_core::now_ms(), &entry, &ctx, Some(&key));
        store.append_audit(&rec).map_err(|e| ImportFailure::Failed(e.to_string()))?;
        store.checkpoint_truncate().map_err(|e| ImportFailure::Failed(e.to_string()))?;
    }
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", file.display()));
    }
    let short = format!(
        "sha256={} original={} exchanges={} segment={}",
        &sha[..16.min(sha.len())],
        report.original_project_id.as_deref().unwrap_or("none"),
        report.exchanges,
        report.segment
    );
    Ok((report, short))
}

fn failure(e: ImportFailure) -> AuthError {
    match e {
        ImportFailure::Rejected(m) => AuthError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "import_rejected",
            format!("the file was not accepted: {m}"),
        ),
        ImportFailure::PassphraseNeeded => AuthError::new(
            StatusCode::BAD_REQUEST,
            "passphrase_required",
            "the file is sealed: send its passphrase in the X-ProxyMind-Passphrase header",
        ),
        ImportFailure::NotSealed => {
            AuthError::new(StatusCode::BAD_REQUEST, "not_sealed", "a passphrase was given but the file is not sealed")
        }
        ImportFailure::WrongPassphrase => AuthError::new(
            StatusCode::BAD_REQUEST,
            "wrong_passphrase",
            "wrong passphrase, or the sealed file was changed or cut short",
        ),
        ImportFailure::Account(e) => e.into(),
        ImportFailure::Failed(m) => {
            tracing::error!("project import failed: {m}");
            AuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the project could not be imported")
        }
    }
}

fn too_large(limit: u64) -> AuthError {
    AuthError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "import_too_large",
        format!("the file is larger than the {limit} bytes this server imports (`max_import_bytes`)"),
    )
}

/// `POST /projects/import`: see the module documentation.
pub(crate) async fn projects_import(
    State(st): State<AppState>,
    me: Me,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Body,
) -> AuthResult {
    let sm = server(&st)?;
    let c = signed_in(&me)?;
    if !c.user.server_admin {
        return Err(AuthError::new(StatusCode::FORBIDDEN, "server_admin_required", Perm::ProjectsImport.spec().denial));
    }
    fresh(&sm, c)?;
    // Read only after the caller is known to be allowed: a malformed query is nobody else's business.
    let Query(q) = Query::<ProjectImportQuery>::try_from_uri(&uri)
        .map_err(|_| failed("the query needs `name` (and may have `owner` and `max_bytes`)"))?;
    let host = host(&st)?.clone();
    let limits = host.limits().clone();
    let acting = c.user.id.clone();
    // The passphrase is taken out of the headers at once and lives in one value.
    let passphrase = match headers.get(PASSPHRASE_HEADER) {
        None => None,
        Some(v) => {
            let text = v.to_str().map_err(|_| failed("the passphrase header is not text"))?;
            let p = Passphrase::new(text.to_string());
            if !p.is_strong_enough() {
                return Err(failed("the passphrase is at least 12 characters"));
            }
            Some(p)
        }
    };
    let declared = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limits.max_import_bytes) {
        return Err(too_large(limits.max_import_bytes));
    }
    let count = sm.run(|a| a.count_projects()).await??;
    if count >= limits.max_projects {
        return Err(AuthError::new(
            StatusCode::CONFLICT,
            "project_limit",
            format!("this server holds {count} projects, the most it allows (`max_projects`)"),
        ));
    }
    // The upload, the rebuilt file and (for a sealed file) the unsealed copy: room for them above the watermark.
    let room = declared.unwrap_or(0).saturating_mul(if passphrase.is_some() { 3 } else { 2 });
    if host.disk_low().await || !host.has_room_for(room).await {
        return Err(AuthError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "disk_low",
            "the server's disk has too little room for this import: free some or ask an administrator",
        ));
    }
    let Some(_op) = host.begin_op("::import") else {
        return Err(AuthError::new(
            StatusCode::CONFLICT,
            "operation_in_progress",
            "an import is running: try again when it is done",
        ));
    };
    // The first owner: a named, active account; the administrator by default.
    let owner_name = q.owner.clone();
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
    // Stream the body to disk: hashed later in one pass, counted now, never held in memory.
    let home = host.lifecycle().server_home.clone();
    let incoming = incoming_dir(&home);
    {
        let dir = incoming.clone();
        tokio::task::spawn_blocking(move || private_dir(&dir))
            .await
            .map_err(|_| failed("the upload could not be stored"))?
            .map_err(|e| {
                tracing::error!("incoming directory: {e}");
                failed("the upload could not be stored")
            })?;
    }
    let upload = Temp(incoming.join(format!("{}.upload", random_id().map_err(failed)?)));
    {
        let path = upload.0.clone();
        let file = tokio::task::spawn_blocking(move || pm_service::pm_store::create_private(&path))
            .await
            .map_err(|_| failed("the upload could not be stored"))?
            .map_err(|e| {
                tracing::error!("upload file: {e}");
                failed("the upload could not be stored")
            })?;
        let mut file = tokio::fs::File::from_std(file);
        let mut stream = body.into_data_stream();
        let mut total = 0u64;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| failed("the upload was interrupted"))?;
            total += chunk.len() as u64;
            if total > limits.max_import_bytes {
                return Err(too_large(limits.max_import_bytes));
            }
            file.write_all(&chunk).await.map_err(|e| {
                tracing::error!("upload write: {e}");
                AuthError::new(StatusCode::INSUFFICIENT_STORAGE, "disk_low", "the upload could not be stored")
            })?;
        }
        file.flush().await.map_err(|_| failed("the upload could not be stored"))?;
        if total == 0 {
            return Err(failed("the upload is empty"));
        }
    }
    let (accounts, name, max_bytes) = (sm.accounts.clone(), q.name.clone(), q.max_bytes);
    let path = upload.0.clone();
    let made = tokio::task::spawn_blocking(move || {
        let job = ImportJob {
            accounts: &accounts,
            server_home: &home,
            limits: &limits,
            acting: &acting,
            name: &name,
            owner: &owner_id,
            max_bytes,
            passphrase: passphrase.as_ref(),
        };
        import_managed(&job, &path)
    })
    .await
    .map_err(|_| failed("the project could not be imported"))?
    .map_err(failure)?;
    drop(upload);
    let (project, report) = made;
    let view = admin_view_of(&sm, project.id.clone()).await?;
    Ok(reply(StatusCode::CREATED, &ProjectImportedView { project: view, import: summary(&report) }, &[]))
}
