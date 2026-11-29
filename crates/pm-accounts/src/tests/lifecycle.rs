//! The project lifecycle in the catalogue (ADR-0023 step 4): the state machine, who may drive it, the deletion's
//! records, the trash clock, quota levels and chain notes.

use super::*;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaa";
const DAY: i64 = 86_400;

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

/// An account with no membership of its own (the helpers file new accounts under the project "p").
fn account(e: &Env, admin: &str, name: &str) -> User {
    let u = invited(e, admin, name, Role::Viewer);
    e.acc.remove_membership(admin, "p", &u.id).ok();
    u
}

struct World {
    e: Env,
    admin: User,
    alice: User,
    bob: User,
}

fn world() -> World {
    let e = env();
    let admin = bootstrap(&e);
    let alice = account(&e, &admin.id, "alice");
    let bob = account(&e, &admin.id, "bob");
    e.acc.create_project(&admin.id, &new(A, "Acme", Some(&alice.id))).unwrap();
    e.acc.set_membership(&alice.id, A, &bob.id, Role::Tester).unwrap();
    // A new project's own chain is told who made it and who owns it first; the tests below look at what follows.
    let first = e.acc.chain_notes(A).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(
        (first[0].action.as_str(), first[0].detail.as_str()),
        ("project_created", "first owner alice (role owner)")
    );
    e.acc.clear_chain_notes(A, 1).unwrap();
    World { e, admin, alice, bob }
}

#[test]
fn the_owner_archives_and_unarchives_and_nobody_else_does() {
    let w = world();
    let acc = &w.e.acc;
    // A tester, and an administrator who is not a member, cannot.
    assert!(matches!(acc.archive_project(&w.bob.id, A), Err(AccountError::NotAuthorised)));
    assert!(matches!(acc.archive_project(&w.admin.id, A), Err(AccountError::NotAuthorised)));
    let p = acc.archive_project(&w.alice.id, A).unwrap();
    assert_eq!(p.state, "archived");
    assert!(p.state_at.is_some());
    assert!(acc.archive_project(&w.alice.id, A).is_err(), "only an active project can be archived");
    // An archived project is still listed, with its state, for its members.
    let listed = acc.projects_of_user(&w.bob.id).unwrap();
    assert_eq!(listed[0].0.state, "archived");
    assert!(matches!(acc.unarchive_project(&w.bob.id, A), Err(AccountError::NotAuthorised)));
    assert_eq!(acc.unarchive_project(&w.alice.id, A).unwrap().state, "active");
    assert!(acc.unarchive_project(&w.alice.id, A).is_err());
    // The log has each step and the chain is told on the next open.
    let kinds: Vec<String> = acc.security_log(50).unwrap().into_iter().map(|l| l.kind).collect();
    assert!(kinds.contains(&"project_archived".to_string()) && kinds.contains(&"project_unarchived".to_string()));
    let notes = acc.chain_notes(A).unwrap();
    assert_eq!(notes.iter().map(|n| n.action.as_str()).collect::<Vec<_>>(), ["project_archived", "project_unarchived"]);
    acc.clear_chain_notes(A, 1).unwrap();
    assert_eq!(acc.chain_notes(A).unwrap().len(), 1, "only the notes that were written are dropped");
    assert_eq!(acc.verify_security_log().unwrap(), Ok(acc.security_log(500).unwrap().len()));
}

#[test]
fn an_administrator_suspends_and_the_project_returns_to_where_it_was() {
    let w = world();
    let acc = &w.e.acc;
    assert!(matches!(acc.suspend_project(&w.alice.id, A, "x"), Err(AccountError::NotAuthorised)));
    assert_eq!(acc.suspend_project(&w.admin.id, A, "incident 12").unwrap().state, "suspended");
    assert!(acc.suspend_project(&w.admin.id, A, "again").is_err());
    // An owner cannot lift an administrator's suspension, nor archive a suspended project.
    assert!(matches!(acc.unsuspend_project(&w.alice.id, A), Err(AccountError::NotAuthorised)));
    assert!(acc.archive_project(&w.alice.id, A).is_err());
    assert_eq!(acc.unsuspend_project(&w.admin.id, A).unwrap().state, "active");
    acc.archive_project(&w.alice.id, A).unwrap();
    acc.suspend_project(CONSOLE, A, "").unwrap();
    assert_eq!(acc.unsuspend_project(CONSOLE, A).unwrap().state, "archived", "it comes back as it was");
}

#[test]
fn renaming_is_the_owners_and_is_logged() {
    let w = world();
    let acc = &w.e.acc;
    assert!(matches!(acc.rename_project_by(&w.bob.id, A, "Mine"), Err(AccountError::NotAuthorised)));
    assert!(acc.rename_project_by(&w.alice.id, A, "  ").is_err());
    assert_eq!(acc.rename_project_by(&w.alice.id, A, " Acme 2027 ").unwrap().name, "Acme 2027");
    assert!(acc.security_log(10).unwrap().iter().any(|l| l.kind == "project_renamed"));
    assert_eq!(acc.chain_notes(A).unwrap()[0].detail, "Acme -> Acme 2027");
}

#[test]
fn deleting_needs_the_name_and_removes_access_but_leaves_a_record_with_the_last_head() {
    let w = world();
    let acc = &w.e.acc;
    let token = acc.create_token(&w.alice.id, &w.alice.id, A, &NewTokenSpec::new(TokenKind::Agent, "claude")).unwrap();
    let invite = acc.create_invite(&w.alice.id, Role::Viewer, Some(A), Duration::from_secs(3600)).unwrap();
    acc.set_project_trust(
        A,
        &TrustRow { digest: "d".into(), by: "human:alice".into(), at_ms: 1, basis: "created".into() },
    )
    .unwrap();
    acc.set_default_project(CONSOLE, A).unwrap();
    // Not a tester; not without the name; not the wrong name.
    assert!(matches!(acc.begin_delete_project(&w.bob.id, A, Some("Acme")), Err(AccountError::NotAuthorised)));
    assert!(acc.begin_delete_project(&w.alice.id, A, None).is_err());
    assert!(acc.begin_delete_project(&w.alice.id, A, Some("acme")).is_err());
    assert_eq!(acc.get_project(A).unwrap().unwrap().state, "active", "a refused delete changes nothing");
    let p = acc.begin_delete_project(&w.alice.id, A, Some("Acme")).unwrap();
    assert_eq!((p.state.as_str(), p.prior_state.as_deref()), ("deleting", Some("active")));
    assert!(!p.delete_logged);
    assert_eq!(
        acc.begin_delete_project(&w.alice.id, A, Some("Acme")).unwrap().state,
        "deleting",
        "a retry is harmless"
    );
    assert!(acc.deleting_projects().unwrap().iter().any(|p| p.id == A));
    // The records step: once.
    let head = "ab".repeat(32);
    acc.finish_delete_records(A, Some((41, &head)), 123_456).unwrap();
    acc.finish_delete_records(A, Some((99, "ff")), 1).unwrap();
    assert!(acc.members_of_project(A).unwrap().is_empty());
    assert!(acc.project_trust(A).unwrap().is_none());
    assert_eq!(acc.default_project().unwrap(), None);
    assert_eq!(acc.token_project(token.token.expose()).unwrap().as_deref(), Some(A), "the row is still there");
    assert!(acc.get_token(&token.info.id).unwrap().unwrap().revoked_at.is_some(), "the token is revoked");
    assert!(acc.accept_invite(invite.token.expose(), "late", "Late", PW, &c()).is_err(), "the invite is dead");
    let log = acc.security_log(100).unwrap();
    let deleted: Vec<_> = log.iter().filter(|l| l.kind == "project_deleted").collect();
    assert_eq!(deleted.len(), 1, "the record is written once");
    for want in [A, &head, "records=41", "bytes=123456", "Acme"] {
        assert!(deleted[0].detail.contains(want), "{want} in {}", deleted[0].detail);
    }
    assert_eq!(deleted[0].actor, format!("user:{}", w.alice.id));
    // The trash: marked once the directory moved; the clock starts then.
    acc.mark_project_trashed(A, "/srv/trash/x").unwrap();
    let p = acc.get_project(A).unwrap().unwrap();
    assert_eq!((p.state.as_str(), p.trash_dir.as_deref()), ("deleted", Some("/srv/trash/x")));
    assert!(acc.expired_trash(7, w.e.clock.now() + 7 * DAY - 1).unwrap().is_empty());
    assert_eq!(acc.expired_trash(7, w.e.clock.now() + 7 * DAY).unwrap().len(), 1);
    // A project is purged only from the trash, and then nothing of it is left but the log.
    acc.forget_project(A).unwrap();
    assert!(acc.get_project(A).unwrap().is_none());
    assert!(acc.security_log(100).unwrap().iter().any(|l| l.kind == "project_purged"));
    assert!(acc.security_log(100).unwrap().iter().any(|l| l.kind == "project_deleted"), "the record outlives the row");
    assert_eq!(acc.verify_security_log().unwrap(), Ok(acc.security_log(500).unwrap().len()));
}

#[test]
fn an_unfinished_deletion_is_visible_and_the_steps_can_be_repeated() {
    let w = world();
    let acc = &w.e.acc;
    acc.begin_delete_project(CONSOLE, A, None).unwrap();
    // The trash step before the records step does nothing: the order is enforced.
    acc.mark_project_trashed(A, "/t").unwrap();
    assert_eq!(acc.get_project(A).unwrap().unwrap().state, "deleting");
    acc.finish_delete_records(A, None, 0).unwrap();
    assert!(
        acc.security_log(10).unwrap().iter().any(|l| l.kind == "project_deleted" && l.detail.contains("head=none"))
    );
    acc.mark_project_trashed(A, "/t").unwrap();
    acc.mark_project_trashed(A, "/other").unwrap();
    assert_eq!(acc.get_project(A).unwrap().unwrap().trash_dir.as_deref(), Some("/t"));
    assert!(acc.deleting_projects().unwrap().is_empty());
    assert!(acc.forget_project(A).is_ok());
    assert!(acc.forget_project(A).is_ok(), "a second purge finds nothing");
}

#[test]
fn only_a_deleted_project_is_purged_and_a_live_one_is_not() {
    let w = world();
    assert!(w.e.acc.forget_project(A).is_err());
    assert!(w.e.acc.restore_project_from_trash(A, &w.alice.id).is_err());
}

#[test]
fn restoring_from_the_trash_needs_an_owner_and_comes_back_untrusted() {
    let w = world();
    let acc = &w.e.acc;
    acc.set_project_trust(
        A,
        &TrustRow { digest: "d".into(), by: "human:alice".into(), at_ms: 1, basis: "created".into() },
    )
    .unwrap();
    acc.begin_delete_project(&w.alice.id, A, Some("Acme")).unwrap();
    acc.finish_delete_records(A, None, 0).unwrap();
    acc.mark_project_trashed(A, "/t").unwrap();
    assert!(matches!(acc.restore_project_from_trash(A, "u_nobody"), Err(AccountError::NoSuchUser)));
    let p = acc.restore_project_from_trash(A, &w.bob.id).unwrap();
    assert_eq!((p.state.as_str(), p.trash_dir), ("active", None));
    let members = acc.members_of_project(A).unwrap();
    assert_eq!((members.len(), members[0].user_id.as_str(), members[0].role), (1, w.bob.id.as_str(), Role::Owner));
    assert!(acc.project_trust(A).unwrap().is_none(), "the restored project opens in safe mode until an owner confirms");
    assert_eq!(acc.chain_notes(A).unwrap().last().unwrap().action, "project_restored");
}

#[test]
fn an_orphaned_project_gets_an_owner_at_the_console_and_only_then() {
    let w = world();
    let acc = &w.e.acc;
    assert!(acc.assign_owner(A, &w.bob.id).is_err(), "it has an owner");
    acc.disable_user(&w.admin.id, &w.alice.id).unwrap();
    acc.assign_owner(A, &w.bob.id).unwrap();
    assert!(acc.assign_owner("bbbbbbbbbbbbbbbbbbbbbbbb", &w.bob.id).is_err());
    assert!(acc.security_log(20).unwrap().iter().any(|l| l.kind == "project_owner_assigned"));
}

#[test]
fn the_admin_view_has_names_states_and_owners_and_nothing_else() {
    let w = world();
    let view = w.e.acc.admin_projects().unwrap();
    assert_eq!(view.len(), 1);
    assert_eq!((view[0].project.name.as_str(), view[0].owners.as_slice()), ("Acme", ["alice".to_string()].as_slice()));
}

#[test]
fn quota_levels_are_written_once_per_change() {
    let w = world();
    let acc = &w.e.acc;
    assert_eq!(acc.set_quota_level(A, 0, 1, 10).unwrap(), None, "no change");
    assert_eq!(acc.set_quota_level(A, 1, 9, 10).unwrap(), Some(0));
    assert_eq!(acc.set_quota_level(A, 1, 9, 10).unwrap(), None);
    assert_eq!(acc.set_quota_level(A, 2, 10, 10).unwrap(), Some(1));
    let log = acc.security_log(50).unwrap();
    assert_eq!(log.iter().filter(|l| l.kind == "project_quota_warning").count(), 1);
    assert_eq!(log.iter().filter(|l| l.kind == "project_quota_reached").count(), 1);
    // Raising the limit resets the level; only an administrator does it.
    assert!(matches!(acc.set_project_max_bytes(&w.alice.id, A, 5), Err(AccountError::NotAuthorised)));
    assert!(acc.set_project_max_bytes(&w.admin.id, A, 0).is_err());
    let p = acc.set_project_max_bytes(&w.admin.id, A, 1 << 20).unwrap();
    assert_eq!((p.max_bytes, p.quota_level), (1 << 20, 0));
}

#[test]
fn scheduled_work_asks_whether_the_person_is_still_a_member() {
    let w = world();
    let acc = &w.e.acc;
    assert_eq!(acc.may_run_scheduled(A, "bob", Role::Tester).unwrap(), Ok(()));
    acc.set_membership(&w.alice.id, A, &w.bob.id, Role::Viewer).unwrap();
    assert!(acc.may_run_scheduled(A, "bob", Role::Tester).unwrap().unwrap_err().contains("viewer"));
    acc.remove_membership(&w.alice.id, A, &w.bob.id).unwrap();
    assert!(acc.may_run_scheduled(A, "bob", Role::Tester).unwrap().is_err());
    assert!(acc.may_run_scheduled(A, "nobody", Role::Tester).unwrap().is_err());
    acc.set_membership(&w.alice.id, A, &w.bob.id, Role::Tester).unwrap();
    acc.disable_user(&w.admin.id, &w.bob.id).unwrap();
    assert!(acc.may_run_scheduled(A, "bob", Role::Tester).unwrap().is_err(), "a disabled account is not a runner");
}
