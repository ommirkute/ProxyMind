//! `proxymind server project ...` at the console (ADR-0023 step 4): create, backup and backups, archive and
//! unarchive, suspend and restore from a backup, quota, limits, delete with a trash, restore from the trash and purge.
//! No server runs: the console works on the server home, which is its authority.

use std::path::{Path, PathBuf};
use std::process::Command;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pm-console-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pm(args: &[&str], home: &Path) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_proxymind"));
    c.env("HOME", home).env("USERPROFILE", home).env_remove("PROXYMIND_HOME").env_remove("PROXYMIND_PROJECT");
    c.args(["server", "project"]).args(args).args(["--server-home", home.join("server").to_str().unwrap()]);
    c.output().unwrap()
}

fn ok(args: &[&str], home: &Path) -> String {
    let out = pm(args, home);
    assert!(
        out.status.success(),
        "{args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn refused(args: &[&str], home: &Path) -> String {
    let out = pm(args, home);
    assert!(!out.status.success(), "{args:?} must be refused");
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// The server home's accounts, with cheap password hashing (these tests make accounts and check nothing about them).
fn accounts(sh: &Path) -> pm_accounts::Accounts {
    let key = pm_accounts::ServerKey::load_or_create(&sh.join("server.key")).unwrap();
    pm_accounts::Accounts::open_with(
        &sh.join("server.db"),
        key,
        pm_accounts::Config::insecure_for_tests(),
        std::sync::Arc::new(pm_accounts::SystemClock),
    )
    .unwrap()
}

fn listed(home: &Path) -> Vec<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(&ok(&["list", "--json"], home)).unwrap().as_array().unwrap().clone()
}

#[test]
fn the_console_drives_a_project_through_its_whole_life() {
    let d = dir("life");
    let sh = d.join("server");
    std::fs::create_dir_all(&sh).unwrap();
    // A server home with one account (the first project's owner).
    {
        let acc = accounts(&sh);
        let t = acc.create_setup_token().unwrap();
        acc.bootstrap_owner(t.token.expose(), "owner", "Owner", "correct horse battery staple", &Default::default())
            .unwrap();
    }
    let roe = d.join("roe.yaml");
    std::fs::write(&roe, "version: 1\nscope:\n  include: [\"https://client.example/\"]\n").unwrap();
    let said = ok(&["create", "--name", "Acme", "--owner", "owner", "--roe", roe.to_str().unwrap()], &d);
    let id = said.split_whitespace().nth(2).unwrap().to_string();
    assert_eq!(id.len(), 24, "{said}");
    let row = || listed(&d).into_iter().find(|p| p["id"] == id.as_str()).unwrap();
    assert_eq!((row()["state"].as_str(), row()["max_bytes"].as_i64()), (Some("active"), Some(10 << 30)));

    // Backups: take one, list it; the file is private.
    assert!(ok(&["backups", &id], &d).contains("No backups"));
    let said = ok(&["backup", &id], &d);
    assert!(said.contains("Backup written"), "{said}");
    let listing = ok(&["backups", &id], &d);
    assert!(listing.contains(".pmproj"), "{listing}");
    let backup = std::fs::read_dir(sh.join("backups").join(&id)).unwrap().next().unwrap().unwrap().path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&backup).unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(std::fs::metadata(sh.join("backups").join(&id)).unwrap().permissions().mode() & 0o077, 0);
    }

    // Archive and unarchive; suspend and unsuspend.
    ok(&["archive", &id], &d);
    assert_eq!(row()["state"], "archived");
    assert!(refused(&["archive", &id], &d).contains("state"), "only an active project");
    ok(&["unarchive", &id], &d);
    // A restore needs the project out of use.
    assert!(refused(&["restore", &id], &d).contains("suspend it first"));
    ok(&["suspend", &id, "--reason", "restoring"], &d);
    assert_eq!(row()["state"], "suspended");
    let said = ok(&["restore", &id, "--backup", backup.file_name().unwrap().to_str().unwrap()], &d);
    assert!(said.contains("Restored"), "{said}");
    assert!(refused(&["restore", &id, "--backup", "../../server.db"], &d).contains("not a path"));
    ok(&["unsuspend", &id], &d);
    assert_eq!(row()["state"], "active");

    // The quota and the limits.
    ok(&["quota", &id, "1048576"], &d);
    assert_eq!(row()["max_bytes"], 1_048_576);
    assert!(refused(&["quota", &id, "0"], &d).contains("more than zero"));
    let limits = ok(&["limits", "--backup-keep", "5", "--trash-days", "3", "--free-disk-watermark", "1000"], &d);
    assert!(limits.contains("backup_keep 5") && limits.contains("trash_days 3"), "{limits}");
    let again = ok(&["limits"], &d);
    assert!(again.contains("backup_keep 5") && again.contains("free_disk_watermark 1000"), "{again}");

    // Delete needs --yes, goes to the trash with a record, and comes back at the console with a named owner.
    assert!(refused(&["delete", &id], &d).contains("--yes"));
    let said = ok(&["delete", &id, "--yes"], &d);
    assert!(said.contains("Deleted") && said.contains("3 days"), "{said}");
    assert_eq!(row()["state"], "deleted");
    assert!(!sh.join("projects").join(&id).exists());
    let trash = PathBuf::from(row()["trash_dir"].as_str().unwrap());
    assert!(trash.join("project.pmproj").exists());
    let said = ok(&["restore", &id, "--trash", "--owner", "owner"], &d);
    assert!(said.contains("Restored"), "{said}");
    assert_eq!(row()["state"], "active");
    assert!(sh.join("projects").join(&id).join("project.pmproj").exists() && !trash.exists());
    assert!(refused(&["restore", &id, "--trash"], &d).contains("--owner"));

    // Deleted again, purged now: the trash and every backup go together, and the project is gone from the list.
    ok(&["delete", &id, "--yes"], &d);
    assert!(refused(&["purge", &id], &d).contains("--yes"));
    ok(&["purge", &id, "--yes"], &d);
    assert!(listed(&d).is_empty());
    assert!(!sh.join("backups").join(&id).exists());
    assert!(std::fs::read_dir(sh.join("trash")).map_or(true, |mut r| r.next().is_none()));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_orphaned_project_gets_an_owner_at_the_console() {
    let d = dir("owner");
    let sh = d.join("server");
    std::fs::create_dir_all(&sh).unwrap();
    let (admin, bob) = {
        let acc = accounts(&sh);
        let t = acc.create_setup_token().unwrap();
        let admin = acc
            .bootstrap_owner(t.token.expose(), "owner", "Owner", "correct horse battery staple", &Default::default())
            .unwrap();
        let invite = acc.create_invite(&admin.id, pm_accounts::Role::Viewer, None, Duration::from_secs(3600)).unwrap();
        let bob = acc
            .accept_invite(invite.token.expose(), "bob", "Bob", "correct horse battery staple", &Default::default())
            .unwrap();
        (admin, bob)
    };
    let roe = d.join("roe.yaml");
    std::fs::write(&roe, "version: 1\nscope:\n  include: [\"https://client.example/\"]\n").unwrap();
    let said = ok(&["create", "--name", "Acme", "--owner", "bob", "--roe", roe.to_str().unwrap()], &d);
    let id = said.split_whitespace().nth(2).unwrap().to_string();
    assert!(refused(&["set-owner", &id, "owner"], &d).contains("has an owner"));
    {
        let acc = accounts(&sh);
        acc.disable_user(&admin.id, &bob.id).unwrap();
    }
    ok(&["set-owner", &id, "owner"], &d);
    let acc = accounts(&sh);
    assert!(acc.members_of_project(&id).unwrap().iter().any(|m| m.user_id == admin.id));
    let _ = std::fs::remove_dir_all(&d);
}

/// Import at the console (ADR-0023 step 6): a backup is a project file, so it is a good file to import. The new project
/// has its own id and opens in safe mode; a file that is not a project file, or an owner who does not exist, makes nothing.
#[test]
fn the_console_imports_a_project_file_by_rebuild() {
    let d = dir("import");
    let sh = d.join("server");
    std::fs::create_dir_all(&sh).unwrap();
    {
        let acc = accounts(&sh);
        let t = acc.create_setup_token().unwrap();
        acc.bootstrap_owner(t.token.expose(), "owner", "Owner", "correct horse battery staple", &Default::default())
            .unwrap();
    }
    let roe = d.join("roe.yaml");
    std::fs::write(&roe, "version: 1\nscope:\n  include: [\"https://client.example/\"]\n").unwrap();
    let said = ok(&["create", "--name", "Acme", "--owner", "owner", "--roe", roe.to_str().unwrap()], &d);
    let id = said.split_whitespace().nth(2).unwrap().to_string();
    ok(&["backup", &id], &d);
    let backup = std::fs::read_dir(sh.join("backups").join(&id)).unwrap().next().unwrap().unwrap().path();

    let said = ok(&["import", backup.to_str().unwrap(), "--name", "Copy", "--owner", "owner"], &d);
    assert!(said.contains("Imported") && said.contains("safe mode"), "{said}");
    let rows = listed(&d);
    assert_eq!(rows.len(), 2);
    let copy = rows.iter().find(|p| p["name"] == "Copy").unwrap();
    assert_ne!(copy["id"], id.as_str());
    assert_eq!(copy["state"], "active");
    assert_eq!(copy["owners"], serde_json::json!(["owner"]));
    // The rules came along; the file is the server's own now, with a new project id.
    let file = sh.join("projects").join(copy["id"].as_str().unwrap()).join("project.pmproj");
    let store = pm_store::Store::open(&file).unwrap();
    assert_eq!(store.get_setting("project_id").unwrap().as_deref(), copy["id"].as_str());
    assert_eq!(store.get_setting("imported_from").unwrap().as_deref(), Some(id.as_str()));
    assert!(store.get_setting("roe").unwrap().unwrap().contains("client.example"));
    drop(store);

    let junk = d.join("junk.pmproj");
    std::fs::write(&junk, b"this is not a project file at all").unwrap();
    let why = refused(&["import", junk.to_str().unwrap(), "--name", "Junk", "--owner", "owner"], &d);
    assert!(why.contains("not accepted"), "{why}");
    let why = refused(&["import", backup.to_str().unwrap(), "--name", "X", "--owner", "nobody"], &d);
    assert!(why.contains("nobody"), "{why}");
    assert_eq!(listed(&d).len(), 2, "a refused import makes nothing");
    assert_eq!(std::fs::read_dir(sh.join("projects")).unwrap().count(), 2);
    ok(&["limits", "--max-import-bytes", "1000"], &d);
    let why = refused(&["import", backup.to_str().unwrap(), "--name", "Big", "--owner", "owner"], &d);
    assert!(why.contains("not accepted"), "{why}");
    let _ = std::fs::remove_dir_all(&d);
}

use std::time::Duration;
