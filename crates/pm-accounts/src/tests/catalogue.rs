//! The project catalogue, trust rows, limits and per-project keys (ADR-0023 step 3).

use super::*;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbb";

fn new<'a>(id: &'a str, name: &'a str, owner: Option<&'a str>) -> NewProject<'a> {
    NewProject {
        id,
        name,
        path_kind: PathKind::Managed,
        path: None,
        owner,
        max_bytes: None,
        audit_key: AuditKeyScheme::Project,
    }
}

/// `invited` files the account under project "p"; these tests want accounts with no membership of their own.
fn account(e: &Env, admin: &str, name: &str) -> User {
    let u = invited(e, admin, name, Role::Viewer);
    e.acc.remove_membership(admin, "p", &u.id).ok();
    u
}

#[test]
fn an_administrator_or_the_console_creates_a_project_and_its_first_owner() {
    let e = env();
    let admin = bootstrap(&e);
    let alice = account(&e, &admin.id, "alice");
    let p = e.acc.create_project(&admin.id, &new(A, "  Acme  ", Some(&alice.id))).unwrap();
    assert_eq!((p.name.as_str(), p.state.as_str()), ("Acme", "active"));
    assert_eq!(p.max_bytes, DEFAULT_MAX_BYTES);
    assert!(!p.resident && p.audit_key == AuditKeyScheme::Project);
    let members = e.acc.members_of_project(A).unwrap();
    assert_eq!((members.len(), members[0].user_id.as_str(), members[0].role), (1, alice.id.as_str(), Role::Owner));
    // The console may, too; an ordinary account may not; ids and names are checked; an id is used once.
    e.acc.create_project(CONSOLE, &new(B, "Beta", None)).unwrap();
    let c = "cccccccccccccccccccccccc";
    assert!(matches!(e.acc.create_project(&alice.id, &new(c, "x", None)), Err(AccountError::NotAuthorised)));
    assert!(e.acc.create_project(CONSOLE, &new("short", "x", None)).is_err());
    assert!(e.acc.create_project(CONSOLE, &new(c, "   ", None)).is_err());
    assert!(e.acc.create_project(CONSOLE, &new(A, "again", None)).is_err());
    assert!(matches!(e.acc.create_project(CONSOLE, &new(c, "x", Some("u_nobody"))), Err(AccountError::NoSuchUser)));
    assert!(e.acc.get_project(c).unwrap().is_none(), "a refused create leaves nothing behind");
    let log = e.acc.security_log(50).unwrap();
    assert!(log.iter().any(|l| l.kind == "project_created" && l.detail.starts_with(A)));
    assert_eq!(e.acc.verify_security_log().unwrap(), Ok(log.len()));
}

#[test]
fn listing_for_a_person_is_a_join_over_their_memberships() {
    let e = env();
    let admin = bootstrap(&e);
    let alice = account(&e, &admin.id, "alice");
    let bob = account(&e, &admin.id, "bob");
    e.acc.create_project(CONSOLE, &new(A, "A", Some(&alice.id))).unwrap();
    e.acc.create_project(CONSOLE, &new(B, "B", Some(&bob.id))).unwrap();
    e.acc.set_membership(&bob.id, B, &alice.id, Role::Viewer).unwrap();
    let alice_sees: Vec<_> = e.acc.projects_of_user(&alice.id).unwrap().into_iter().map(|(p, r)| (p.id, r)).collect();
    assert_eq!(alice_sees, [(A.to_string(), Role::Owner), (B.to_string(), Role::Viewer)]);
    assert_eq!(e.acc.projects_of_user(&bob.id).unwrap().len(), 1);
    // A server administrator who is a member of nothing sees nothing of their own.
    assert!(e.acc.projects_of_user(&admin.id).unwrap().is_empty());
    assert_eq!(e.acc.list_projects().unwrap().len(), 2);
}

#[test]
fn registering_is_idempotent_and_keeps_the_id_and_the_members() {
    let e = env();
    let admin = bootstrap(&e);
    // A server that served one project before: a membership under its id, and no catalogue.
    e.acc.set_membership(&admin.id, A, &admin.id, Role::Owner).unwrap();
    let reg = NewProject {
        id: A,
        name: "engagement",
        path_kind: PathKind::External,
        path: Some("/srv/engagement.pmproj"),
        owner: None,
        max_bytes: None,
        audit_key: AuditKeyScheme::Server,
    };
    let p = e.acc.register_project(CONSOLE, &reg).unwrap();
    assert_eq!(p.path_kind, PathKind::External);
    assert_eq!(p.path.as_deref(), Some("/srv/engagement.pmproj"));
    assert_eq!(p.audit_key, AuditKeyScheme::Server);
    let again = e.acc.register_project(CONSOLE, &NewProject { name: "renamed", ..reg.clone() }).unwrap();
    assert_eq!(again, p, "a second registration changes nothing");
    assert_eq!(e.acc.members_of_project(A).unwrap().len(), 1, "the membership survived");
    assert!(e.acc.create_project(CONSOLE, &NewProject { id: B, path: None, ..reg }).is_err(), "external needs a path");
}

#[test]
fn the_default_project_must_exist_and_is_set_once_by_the_server() {
    let e = env();
    assert_eq!(e.acc.default_project().unwrap(), None);
    assert!(e.acc.set_default_project(CONSOLE, A).is_err());
    e.acc.create_project(CONSOLE, &new(A, "A", None)).unwrap();
    e.acc.create_project(CONSOLE, &new(B, "B", None)).unwrap();
    assert!(e.acc.set_default_project_if_unset(CONSOLE, A).unwrap());
    assert!(!e.acc.set_default_project_if_unset(CONSOLE, B).unwrap(), "an existing default is not replaced");
    assert_eq!(e.acc.default_project().unwrap().as_deref(), Some(A));
    e.acc.set_default_project(CONSOLE, B).unwrap();
    assert_eq!(e.acc.default_project().unwrap().as_deref(), Some(B));
}

#[test]
fn trust_rows_and_limits_round_trip() {
    let e = env();
    assert_eq!(e.acc.project_trust(A).unwrap(), None);
    let row = TrustRow { digest: "d1".into(), by: "human:alice".into(), at_ms: 5, basis: "created".into() };
    e.acc.set_project_trust(A, &row).unwrap();
    e.acc.set_project_trust(B, &TrustRow { digest: "d2".into(), ..row.clone() }).unwrap();
    assert_eq!(e.acc.project_trust(A).unwrap(), Some(row.clone()));
    let newer = TrustRow { digest: "d3".into(), basis: "confirmed".into(), ..row };
    e.acc.set_project_trust(A, &newer).unwrap();
    assert_eq!(e.acc.project_trust(A).unwrap(), Some(newer));
    assert_eq!(e.acc.project_trust(B).unwrap().unwrap().digest, "d2", "one project's record is not another's");
    e.acc.clear_project_trust(A).unwrap();
    assert_eq!(e.acc.project_trust(A).unwrap(), None);

    let d = e.acc.host_limits().unwrap();
    assert_eq!(
        (d.max_open_projects, d.idle_close_secs, d.max_inflight_requests, d.max_event_streams),
        (16, 900, 64, 16)
    );
    e.acc.set_host_limits(CONSOLE, &HostLimits { max_open_projects: 2, idle_close_secs: 30, ..d }).unwrap();
    let l = e.acc.host_limits().unwrap();
    assert_eq!((l.max_open_projects, l.idle_close_secs), (2, 30));
}

#[test]
fn a_token_names_its_project_without_being_checked() {
    let e = env();
    let admin = bootstrap(&e);
    e.acc.create_project(CONSOLE, &new(A, "A", Some(&admin.id))).unwrap();
    let t = e.acc.create_token(&admin.id, &admin.id, A, &NewTokenSpec::new(TokenKind::Agent, "claude")).unwrap();
    assert_eq!(e.acc.token_project(t.token.expose()).unwrap().as_deref(), Some(A));
    assert_eq!(e.acc.token_project("pm3_agent_nothing").unwrap(), None);
    assert_eq!(e.acc.token_project("garbage").unwrap(), None);
    e.acc.revoke_token(&admin.id, &t.info.id).unwrap();
    assert_eq!(e.acc.token_project(t.token.expose()).unwrap().as_deref(), Some(A), "revocation is authenticate's job");
}

#[test]
fn a_project_audit_key_belongs_to_its_project() {
    let k = key();
    let a = k.derive_for(KeyPurpose::AuditChain, A);
    assert_ne!(a, k.derive_for(KeyPurpose::AuditChain, B));
    assert_ne!(a, k.derive(KeyPurpose::AuditChain));
    assert_ne!(a, k.derive_for(KeyPurpose::ApiToken, A));
    assert_eq!(a, key().derive_for(KeyPurpose::AuditChain, A), "stable across runs");
}
