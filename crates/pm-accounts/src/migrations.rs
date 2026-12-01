//! `server.db` schema. Append-only: never edit a released entry (tracked in `user_version`).
//!
//! Tables ADR-0022 lists that later steps add as new entries: `oidc_providers` (the fourth entry, step 8) and `checkpoints`. `tokens`
//! is the second entry (step 5); `enrolment_links` and `server_settings` the third (step 7). A passkey needs no schema
//! of its own: a `credentials` row of kind `passkey` with the credential id in `external_id`, the COSE public key in
//! `secret`, the signature counter in `counter`, the user's name for it in `label` and transports, AAGUID and backup
//! flags in `meta`. OIDC links use kind `oidc` with `(iss, sub)` in `external_id`.

pub(crate) const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    server_admin  INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    last_login_at INTEGER
);

CREATE TABLE credentials (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('password', 'totp', 'passkey', 'oidc')),
    label        TEXT,
    external_id  BLOB,
    secret       BLOB,
    enabled      INTEGER NOT NULL DEFAULT 1,
    counter      INTEGER NOT NULL DEFAULT 0,
    meta         TEXT,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE INDEX credentials_user ON credentials(user_id);
CREATE UNIQUE INDEX credentials_one_per_user ON credentials(user_id, kind) WHERE kind IN ('password', 'totp');
CREATE UNIQUE INDEX credentials_external ON credentials(kind, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE recovery_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    used_at    INTEGER,
    UNIQUE (user_id, code_hash)
);

CREATE TABLE sessions (
    id_hash             BLOB PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    auth_method         TEXT NOT NULL,
    created_at          INTEGER NOT NULL,
    authenticated_at    INTEGER NOT NULL,
    last_seen_at        INTEGER NOT NULL,
    idle_expires_at     INTEGER NOT NULL,
    absolute_expires_at INTEGER NOT NULL,
    rotated_from        BLOB,
    client_addr         TEXT,
    user_agent          TEXT,
    revoked_at          INTEGER,
    revoked_reason      TEXT
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE pending_logins (
    id_hash     BLOB PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL CHECK (purpose IN ('second_factor', 'enrol')),
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    client_addr TEXT
);

CREATE TABLE memberships (
    project_id TEXT NOT NULL,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT NOT NULL CHECK (role IN ('owner', 'tester', 'viewer')),
    created_at INTEGER NOT NULL,
    created_by TEXT,
    PRIMARY KEY (project_id, user_id)
);

CREATE TABLE invites (
    id         TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    role       TEXT NOT NULL CHECK (role IN ('owner', 'tester', 'viewer')),
    project_id TEXT,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    used_by    TEXT,
    revoked_at INTEGER
);

CREATE TABLE setup_tokens (
    id         TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    kind       TEXT NOT NULL CHECK (kind IN ('bootstrap', 'reset')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER
);

CREATE TABLE login_throttle (
    scope           TEXT NOT NULL CHECK (scope IN ('account', 'address')),
    key             TEXT NOT NULL,
    failures        INTEGER NOT NULL,
    last_failure_at INTEGER NOT NULL,
    blocked_until   INTEGER NOT NULL,
    PRIMARY KEY (scope, key)
);

CREATE TABLE security_audit (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    at          INTEGER NOT NULL,
    kind        TEXT NOT NULL,
    user_id     TEXT,
    actor       TEXT NOT NULL,
    client_addr TEXT,
    detail      TEXT NOT NULL,
    prev        BLOB NOT NULL,
    mac         BLOB NOT NULL
);
"#,
    r#"
CREATE TABLE tokens (
    id             TEXT PRIMARY KEY,
    token_hash     BLOB NOT NULL UNIQUE,
    kind           TEXT NOT NULL CHECK (kind IN ('agent', 'ci', 'plugin')),
    name           TEXT NOT NULL,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id     TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('tester', 'viewer')),
    tier_cap       TEXT,
    created_at     INTEGER NOT NULL,
    created_by     TEXT NOT NULL,
    expires_at     INTEGER NOT NULL,
    last_used_at   INTEGER,
    use_count      INTEGER NOT NULL DEFAULT 0,
    revoked_at     INTEGER,
    revoked_reason TEXT
);
CREATE INDEX tokens_user ON tokens(user_id);
CREATE INDEX tokens_project ON tokens(project_id);
"#,
    // Passkeys (step 7). Passkey credentials themselves need no schema (a `credentials` row of kind `passkey`); this
    // adds the one-time enrolment links an owner issues for recovery, and the server-wide settings ("require a
    // passkey").
    r#"
CREATE TABLE enrolment_links (
    id         TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    revoked_at INTEGER
);
CREATE INDEX enrolment_links_user ON enrolment_links(user_id);

CREATE TABLE server_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    updated_by TEXT
);
"#,
    // OIDC (step 8). Linked identities need no schema (a `credentials` row of kind `oidc`, `external_id` = issuer, a
    // newline and `sub`); this adds the providers the server admin configures. The client secret is sealed
    // (ChaCha20-Poly1305 under the OIDC key, the provider id as associated data) and never returned by the API.
    r#"
CREATE TABLE oidc_providers (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    issuer              TEXT NOT NULL UNIQUE,
    client_id           TEXT NOT NULL,
    client_secret       BLOB,
    scopes              TEXT NOT NULL,
    group_claim         TEXT,
    role_map            TEXT NOT NULL,
    auto_create_domains TEXT NOT NULL,
    email_linking       INTEGER NOT NULL DEFAULT 0,
    required_acr        TEXT NOT NULL,
    required_amr        TEXT NOT NULL,
    enabled             INTEGER NOT NULL DEFAULT 1,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    updated_by          TEXT
);
"#,
    // The project catalogue (ADR-0023 step 3): which projects this server has, where their files are, and what is known
    // about them without opening them (`size_bytes`, `exchange_count`, `last_activity` and `resident` are caches the
    // host writes), and F-2's trust records, which on a server live here and not in `<home>/project-trust.json`.
    // `audit_key` says which key the project's audit chain was started with: `project` (derived from the server key and
    // the project id) or `server` (a project that already had a chain keyed with the server-wide key when it was
    // registered: its earlier records only verify under that key).
    r#"
CREATE TABLE projects (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN
                       ('active', 'archived', 'sealed', 'suspended', 'deleting', 'deleted', 'importing')),
    created_by     TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    path_kind      TEXT NOT NULL CHECK (path_kind IN ('managed', 'external')),
    path           TEXT,
    max_bytes      INTEGER NOT NULL,
    last_activity  INTEGER,
    size_bytes     INTEGER NOT NULL DEFAULT 0,
    exchange_count INTEGER NOT NULL DEFAULT 0,
    resident       INTEGER NOT NULL DEFAULT 0,
    audit_key      TEXT NOT NULL DEFAULT 'project' CHECK (audit_key IN ('project', 'server'))
);

CREATE TABLE project_trust (
    project_id TEXT PRIMARY KEY,
    digest     TEXT NOT NULL,
    by_user    TEXT NOT NULL,
    at         INTEGER NOT NULL,
    basis      TEXT NOT NULL
);
"#,
    // Project lifecycle (ADR-0023 step 4). The state machine's progress lives in the row, so a crash is finished at
    // the next start: state_at is when the state last changed (for a deleted project, when it went to the trash: the
    // trash clock), prior_state the state a suspended or deleted project came from (what an unsuspend or a restore
    // returns to), trash_dir where a deleted project's directory went, deleted_by who asked, delete_logged that the
    // deletion record is in the security log and the memberships, tokens, invites and trust are gone (the step that
    // must happen once), last_backup_at the newest snapshot, quota_level 0 under 90% of the size limit, 1 at or over
    // 90%, 2 at the limit (so the warnings are written once, not on every look), and chain_notes what the project's
    // own audit chain must be told when the project next opens (a JSON list: the chain cannot be written while the
    // project is closed).
    r#"
ALTER TABLE projects ADD COLUMN state_at INTEGER;
ALTER TABLE projects ADD COLUMN prior_state TEXT;
ALTER TABLE projects ADD COLUMN trash_dir TEXT;
ALTER TABLE projects ADD COLUMN deleted_by TEXT;
ALTER TABLE projects ADD COLUMN delete_logged INTEGER NOT NULL DEFAULT 0;
ALTER TABLE projects ADD COLUMN last_backup_at INTEGER;
ALTER TABLE projects ADD COLUMN quota_level INTEGER NOT NULL DEFAULT 0;
ALTER TABLE projects ADD COLUMN chain_notes TEXT;
"#,
    // The `capture` token kind (ADR-0023 step 7). SQLite cannot change a CHECK, so the table is rebuilt: the same
    // columns and indexes, the kind list one longer. Nothing references `tokens`, so the swap needs no foreign-key
    // pragma; the rows are copied as they are.
    r#"
CREATE TABLE tokens_new (
    id             TEXT PRIMARY KEY,
    token_hash     BLOB NOT NULL UNIQUE,
    kind           TEXT NOT NULL CHECK (kind IN ('agent', 'ci', 'plugin', 'capture')),
    name           TEXT NOT NULL,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id     TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('tester', 'viewer')),
    tier_cap       TEXT,
    created_at     INTEGER NOT NULL,
    created_by     TEXT NOT NULL,
    expires_at     INTEGER NOT NULL,
    last_used_at   INTEGER,
    use_count      INTEGER NOT NULL DEFAULT 0,
    revoked_at     INTEGER,
    revoked_reason TEXT
);
INSERT INTO tokens_new (id, token_hash, kind, name, user_id, project_id, role, tier_cap, created_at, created_by,
                        expires_at, last_used_at, use_count, revoked_at, revoked_reason)
    SELECT id, token_hash, kind, name, user_id, project_id, role, tier_cap, created_at, created_by,
           expires_at, last_used_at, use_count, revoked_at, revoked_reason FROM tokens;
DROP TABLE tokens;
ALTER TABLE tokens_new RENAME TO tokens;
CREATE INDEX tokens_user ON tokens(user_id);
CREATE INDEX tokens_project ON tokens(project_id);
"#,
    // Per-person preferences (ADR-0025 step 3). One row per account, made on the first change: a person with no row has
    // every preference at its default. `presence_share` is whether the person appears in the project's presence (on by
    // default). The row goes with the account.
    r#"
CREATE TABLE user_prefs (
    user_id        TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    presence_share INTEGER NOT NULL DEFAULT 1 CHECK (presence_share IN (0, 1)),
    updated_at     INTEGER NOT NULL
);
"#,
];

pub(crate) fn apply(conn: &mut rusqlite::Connection) -> crate::error::Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let done = usize::try_from(version).unwrap_or(0);
    if done > MIGRATIONS.len() {
        return Err(crate::error::AccountError::NewerSchema(version));
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(done) {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", (i + 1) as i64)?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn insert(conn: &Connection, id: &str, hash: &str, kind: &str) -> rusqlite::Result<usize> {
        conn.execute(
            &format!(
                "INSERT INTO tokens (id, token_hash, kind, name, user_id, project_id, role, created_at, created_by, \
                 expires_at) VALUES ('{id}', x'{hash}', '{kind}', 'n{id}', 'u_1', 'p', 'tester', 1, 'u_1', 99)"
            ),
            [],
        )
    }

    /// The `capture` token kind needs the `tokens` table rebuilt (SQLite cannot change a CHECK): the rows, the unique hash,
    /// the indexes and the foreign key survive, and the new kind is accepted while other kinds still are not.
    #[test]
    fn the_tokens_table_is_rebuilt_for_the_capture_kind_without_losing_a_row() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();
        // A server.db as the release before this step left it: the first six migrations.
        for (i, sql) in MIGRATIONS[..6].iter().enumerate() {
            conn.execute_batch(sql).unwrap();
            conn.pragma_update(None, "user_version", (i + 1) as i64).unwrap();
        }
        conn.execute(
            "INSERT INTO users (id, username, display_name, status, created_at) VALUES ('u_1', 'a', 'A', 'active', 1)",
            [],
        )
        .unwrap();
        insert(&conn, "t_1", "0102", "agent").unwrap();
        conn.execute("UPDATE tokens SET use_count = 7, name = 'claude' WHERE id = 't_1'", []).unwrap();
        assert!(insert(&conn, "t_x", "09", "capture").is_err(), "the old table does not know the kind");
        apply(&mut conn).unwrap();
        let v: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(v as usize, MIGRATIONS.len());
        let (kind, name, uses): (String, String, i64) = conn
            .query_row("SELECT kind, name, use_count FROM tokens WHERE id = 't_1' AND token_hash = x'0102'", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((kind.as_str(), name.as_str(), uses), ("agent", "claude", 7));
        insert(&conn, "t_2", "0304", "capture").unwrap();
        assert!(insert(&conn, "t_3", "05", "root").is_err(), "other kinds are still refused");
        assert!(insert(&conn, "t_4", "0102", "ci").is_err(), "the hash stays unique");
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'tokens' AND name LIKE 'tokens_%'",
            )
            .unwrap();
        let indexes: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        assert_eq!(indexes.len(), 2, "{indexes:?}");
        // The owner's removal still takes the tokens with it (the foreign key survived the rebuild).
        conn.execute("DELETE FROM users WHERE id = 'u_1'", []).unwrap();
        let left: i64 = conn.query_row("SELECT count(*) FROM tokens", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);
    }
}
