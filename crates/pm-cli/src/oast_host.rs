//! `proxymind oast-host`: the hosted callback server (ADR-0024) and its console administration.
//!
//! `run` serves DNS (UDP and TCP), HTTP callbacks and the API. Projects and tokens are administered here, on the host,
//! with file access to the state directory (the same authority as the data and the key): there is no admin API on the
//! network. A token and the enrollment string that carries it are printed once, on stdout alone, so
//! `ENROLL=$(proxymind oast-host project add acme)` works; everything else goes to stderr. A running server notices
//! console changes within a second.

use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use pm_oastd::store::Store;
use pm_oastd::{Config, DnsConfig, Server};

#[derive(Args, Clone)]
pub struct OastHostArgs {
    /// The state directory: oast.db and server.key (both 0600). Default: $STATE_DIRECTORY (systemd), else
    /// ~/.proxymind-oast
    #[arg(long, env = "PROXYMIND_OAST_DIR")]
    dir: Option<PathBuf>,

    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand, Clone)]
enum Action {
    /// Serve callbacks and the API until interrupted.
    Run(RunArgs),
    /// Projects: who the server keeps callbacks for.
    Project {
        #[command(subcommand)]
        action: ProjectAction,
    },
    /// Tokens: how a project's client reads its callbacks.
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Per-project counts, dropped counts and disk use (no callback content).
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Change a limit stored in oast.db (read when the server starts).
    Limit {
        #[command(subcommand)]
        action: LimitAction,
    },
}

#[derive(Args, Clone)]
struct RunArgs {
    /// The API listener. Loopback only in this version: put a TLS front in front of it to reach it from elsewhere.
    #[arg(long, default_value = "127.0.0.1:7878")]
    api: SocketAddr,
    /// HTTP callbacks, for example 0.0.0.0:80 (needs CAP_NET_BIND_SERVICE below 1024).
    #[arg(long)]
    http: Option<SocketAddr>,
    /// The base URL payloads should use for HTTP callbacks, as GET /v1/info reports it (default: the HTTP listener's
    /// address).
    #[arg(long)]
    http_url: Option<String>,
    /// DNS over UDP and TCP on this address, for example 0.0.0.0:53; needs --zone.
    #[arg(long, requires = "zone")]
    dns: Option<SocketAddr>,
    /// The zone delegated to this server, for example oast.example.net.
    #[arg(long, requires = "dns")]
    zone: Option<String>,
    /// Name server host names for the zone's NS answer (repeat; the first is the SOA's primary).
    #[arg(long = "ns")]
    ns: Vec<String>,
    /// The IPv4 address A answers carry (the server's public address).
    #[arg(long)]
    ip4: Option<Ipv4Addr>,
    /// The IPv6 address AAAA answers carry.
    #[arg(long)]
    ip6: Option<Ipv6Addr>,
}

#[derive(Subcommand, Clone)]
enum ProjectAction {
    /// Add a project and its first token. Prints the enrollment string once.
    Add {
        name: String,
        /// How the project's client will reach the API (goes into the enrollment).
        #[arg(long, default_value = "http://127.0.0.1:7878")]
        api_url: String,
        /// A name for the first token.
        #[arg(long, default_value = "first")]
        label: String,
        /// Token lifetime in days (default 90, at most 365).
        #[arg(long)]
        days: Option<u32>,
    },
    List {
        #[arg(long)]
        json: bool,
    },
    /// Stop storing the project's callbacks at once (its token can still read what is there).
    Suspend {
        name: String,
    },
    Resume {
        name: String,
    },
    /// Remove the project with its tokens and interactions.
    Remove {
        name: String,
        /// Confirm: this deletes the project's interactions.
        #[arg(long)]
        yes: bool,
    },
    /// Move to a new id epoch: every id made so far stops verifying, and the project must be enrolled again.
    Rotate {
        name: String,
    },
}

#[derive(Subcommand, Clone)]
enum TokenAction {
    /// Make another token for a project (for example one per CI pipeline). Prints the enrollment string once.
    Create {
        /// The project's name. (The argument id differs from the global --project file option on purpose.)
        #[arg(id = "oast_project", value_name = "PROJECT")]
        project: String,
        #[arg(long)]
        label: String,
        #[arg(long)]
        days: Option<u32>,
        #[arg(long, default_value = "http://127.0.0.1:7878")]
        api_url: String,
    },
    /// Revoke a token (the number `token list` shows).
    Revoke { id: i64 },
    List {
        #[arg(id = "oast_project", value_name = "PROJECT")]
        project: String,
    },
}

#[derive(Subcommand, Clone)]
enum LimitAction {
    /// Set a limit: retention_days, ack_hours, max_interactions, max_per_id, max_interaction_bytes, max_ids_per_day,
    /// max_db_bytes, per_source_per_min, id_max_age_days.
    Set { name: String, value: u64 },
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

fn state_dir(arg: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(d) = arg {
        return Ok(d);
    }
    if let Some(d) = std::env::var_os("STATE_DIRECTORY").filter(|d| !d.is_empty()) {
        // systemd may give several, colon-separated; the first is ours.
        return Ok(PathBuf::from(d.to_string_lossy().split(':').next().unwrap_or("").to_string()));
    }
    let home = std::env::var_os("HOME").context("no --dir, and no HOME to put .proxymind-oast in")?;
    Ok(PathBuf::from(home).join(".proxymind-oast"))
}

fn date(ms: i64) -> String {
    jiff::Timestamp::from_millisecond(ms)
        .map_or_else(|_| ms.to_string(), |t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
}

pub async fn run(args: OastHostArgs) -> Result<()> {
    let dir = state_dir(args.dir)?;
    match args.action {
        Action::Run(r) => serve(dir, r).await,
        Action::Project { action } => project(&dir, action),
        Action::Token { action } => token(&dir, action),
        Action::Status { json } => status(&dir, json),
        Action::Limit { action: LimitAction::Set { name, value } } => {
            Store::open(&dir)?.set_limit(&name, value)?;
            eprintln!("{name} = {value}; it applies when the server starts");
            Ok(())
        }
    }
}

async fn serve(dir: PathBuf, r: RunArgs) -> Result<()> {
    let mut cfg = Config::new(&dir);
    cfg.api = r.api;
    cfg.http = r.http;
    cfg.http_public_url = r.http_url;
    if let (Some(listen), Some(zone)) = (r.dns, r.zone) {
        cfg.dns = Some(DnsConfig { listen, zone, ns: r.ns, v4: r.ip4, v6: r.ip6 });
    } else if !r.ns.is_empty() || r.ip4.is_some() || r.ip6.is_some() {
        bail!("--ns, --ip4 and --ip6 belong to --dns and --zone");
    }
    let server = Server::start(cfg).await?;
    eprintln!("oast-host: API on http://{}", server.api_addr);
    if let Some(a) = server.http_addr {
        eprintln!("oast-host: HTTP callbacks on {a}");
    }
    if let Some(a) = server.dns_addr {
        eprintln!("oast-host: DNS (UDP and TCP) on {a}");
    }
    if server.http_addr.is_none() && server.dns_addr.is_none() {
        eprintln!("oast-host: no callback listener (pass --http and/or --dns and --zone)");
    }
    wait_for_stop().await?;
    eprintln!("oast-host: stopping");
    server.shutdown().await;
    Ok(())
}

#[cfg(unix)]
async fn wait_for_stop() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        r = tokio::signal::ctrl_c() => r?,
        _ = term.recv() => {}
    }
    Ok(())
}

#[cfg(not(unix))]
async fn wait_for_stop() -> Result<()> {
    tokio::signal::ctrl_c().await?;
    Ok(())
}

fn project(dir: &std::path::Path, action: ProjectAction) -> Result<()> {
    let mut store = Store::open(dir)?;
    match action {
        ProjectAction::Add { name, api_url, label, days } => {
            let now = now_ms();
            let p = store.project_add(&name, now)?;
            let t = store.token_create(&name, &label, days, now)?;
            eprintln!("project {name} added (id {}); token {} expires {}", p.kid, t.id, date(t.expires_ms));
            eprintln!("The enrollment string below holds the token and the id key. It is shown once; keep it secret.");
            writeln!(std::io::stdout(), "{}", store.enrollment(&t, &api_url, None).encode())?;
        }
        ProjectAction::List { json } => {
            let s = store.status()?;
            if json {
                let rows: Vec<_> = s
                    .projects
                    .iter()
                    .map(|p| {
                        serde_json::json!({
                            "name": p.project.name, "id": p.project.kid, "suspended": p.project.suspended,
                            "created_ms": p.created_ms, "tokens": p.tokens_active,
                        })
                    })
                    .collect();
                writeln!(std::io::stdout(), "{}", serde_json::to_string_pretty(&rows)?)?;
            } else {
                writeln!(std::io::stdout(), "{:<24} {:>5}  {:<9} {:>6}  CREATED", "PROJECT", "ID", "STATE", "TOKENS")?;
                for p in &s.projects {
                    let state = if p.project.suspended { "suspended" } else { "active" };
                    writeln!(
                        std::io::stdout(),
                        "{:<24} {:>5}  {:<9} {:>6}  {}",
                        p.project.name,
                        p.project.kid,
                        state,
                        p.tokens_active,
                        date(p.created_ms)
                    )?;
                }
            }
        }
        ProjectAction::Suspend { name } => {
            store.project_set_suspended(&name, true)?;
            eprintln!("project {name} suspended: its callbacks are no longer stored");
        }
        ProjectAction::Resume { name } => {
            store.project_set_suspended(&name, false)?;
            eprintln!("project {name} resumed");
        }
        ProjectAction::Remove { name, yes } => {
            if !yes {
                bail!("this deletes the project's tokens and every interaction stored for it; add --yes to do it");
            }
            store.project_remove(&name)?;
            eprintln!("project {name} removed");
        }
        ProjectAction::Rotate { name } => {
            let p = store.project_rotate(&name)?;
            eprintln!("project {name} is now on a new id epoch: ids made so far stop verifying.");
            eprintln!(
                "Make a new token with `token create {name} --label ...` to get an enrollment with the new id key."
            );
            eprintln!("epoch {}", p.epoch);
        }
    }
    Ok(())
}

fn token(dir: &std::path::Path, action: TokenAction) -> Result<()> {
    let mut store = Store::open(dir)?;
    match action {
        TokenAction::Create { project, label, days, api_url } => {
            let t = store.token_create(&project, &label, days, now_ms())?;
            eprintln!("token {} for project {project} expires {}", t.id, date(t.expires_ms));
            eprintln!("The enrollment string below holds the token and the id key. It is shown once; keep it secret.");
            writeln!(std::io::stdout(), "{}", store.enrollment(&t, &api_url, None).encode())?;
        }
        TokenAction::Revoke { id } => {
            store.token_revoke(id, now_ms())?;
            eprintln!("token {id} revoked");
        }
        TokenAction::List { project } => {
            writeln!(std::io::stdout(), "{:>4}  {:<24} {:<22} {:<22} STATE", "ID", "LABEL", "EXPIRES", "LAST USED")?;
            for t in store.token_list(&project)? {
                let state = if t.revoked_ms.is_some() {
                    "revoked"
                } else if t.expires_ms <= now_ms() {
                    "expired"
                } else {
                    "active"
                };
                writeln!(
                    std::io::stdout(),
                    "{:>4}  {:<24} {:<22} {:<22} {state}",
                    t.id,
                    t.label,
                    date(t.expires_ms),
                    t.last_used_ms.map_or_else(|| "never".to_string(), date)
                )?;
            }
        }
    }
    Ok(())
}

fn status(dir: &std::path::Path, json: bool) -> Result<()> {
    let s = Store::open(dir)?.status()?;
    if json {
        let v = serde_json::json!({
            "db_bytes": s.db_bytes,
            "projects": s.projects.iter().map(|p| serde_json::json!({
                "name": p.project.name, "suspended": p.project.suspended, "stored": p.live,
                "unacked": p.unacked, "dropped": p.dropped, "tokens": p.tokens_active,
            })).collect::<Vec<_>>(),
            "counters": s.counters.iter().cloned().collect::<std::collections::BTreeMap<_, _>>(),
            "counters_saved_ms": s.counters_ms,
        });
        writeln!(std::io::stdout(), "{}", serde_json::to_string_pretty(&v)?)?;
        return Ok(());
    }
    writeln!(std::io::stdout(), "oast.db: {:.1} MiB in use", s.db_bytes as f64 / 1_048_576.0)?;
    writeln!(
        std::io::stdout(),
        "{:<24} {:<9} {:>8} {:>8} {:>8} {:>7}",
        "PROJECT",
        "STATE",
        "STORED",
        "UNACKED",
        "DROPPED",
        "TOKENS"
    )?;
    for p in &s.projects {
        let state = if p.project.suspended { "suspended" } else { "active" };
        writeln!(
            std::io::stdout(),
            "{:<24} {:<9} {:>8} {:>8} {:>8} {:>7}",
            p.project.name,
            state,
            p.live,
            p.unacked,
            p.dropped,
            p.tokens_active
        )?;
    }
    if let Some(at) = s.counters_ms {
        writeln!(std::io::stdout(), "counters of the running server, saved {}:", date(at))?;
        for (name, v) in s.counters.iter().filter(|(_, v)| *v > 0) {
            writeln!(std::io::stdout(), "  {name:<24} {v}")?;
        }
    }
    Ok(())
}
