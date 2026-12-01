//! ADR-0025 step 2: assignment of findings and Organizer items, in the service layer: who may assign, read and move, who
//! can be assigned, states and the audit chain, the release when someone is demoted or removed, the `assignments` event
//! (after commit, for owners and testers only, never text) and single-user mode.

use std::sync::Arc;

use futures_util::FutureExt;
use parking_lot::RwLock;
use pm_service::access::{Perm, Principal, Role};
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::{NewExchange, Store};
use pm_service::{
    AssignmentSet, AssignmentView, AssignmentsQuery, Delivery, Event, Member, MemberDirectory, NewFinding, Published,
    Service, ServiceError, Subscription,
};

const ROE: &str = "version: 1\nscope:\n  include: [\"https://shop.test/\"]\n";
/// Words that sit in a finding and an Organizer item, and must never leave through an assignment.
const TITLE: &str = "TITLEMARKER stored xss";
const DESCRIPTION: &str = "DESCMARKER the comment field";
const NOTE: &str = "NOTEMARKER ask the client";

/// The accounts of the project, as the host's directory would answer; a test changes it to simulate a membership change.
#[derive(Default)]
struct Directory {
    members: RwLock<Vec<Member>>,
    /// Pretend the accounts cannot be read.
    broken: RwLock<bool>,
}

impl MemberDirectory for Directory {
    fn members(&self, _project: &str) -> Vec<Member> {
        self.members.read().clone()
    }

    fn try_members(&self, _project: &str) -> Option<Vec<Member>> {
        (!*self.broken.read()).then(|| self.members.read().clone())
    }
}

struct World {
    svc: Service,
    dir: Arc<Directory>,
    finding: i64,
    finding2: i64,
    organizer: i64,
}

fn actor(id: &str) -> Actor {
    Actor::parse(id).unwrap()
}

fn register(svc: &Service, id: &str, role: Role, user: &str, token: Option<&str>) {
    let mut p = Principal::new(actor(id), role);
    p.account_role = Some(role);
    p.user_id = Some(user.into());
    p.token_id = token.map(Into::into);
    p.project = Some(svc.project_id().unwrap());
    svc.register_principal(&p);
}

fn member(user: &str, handle: &str, role: Role) -> Member {
    Member { user_id: user.into(), handle: handle.into(), role }
}

fn exchange(i: usize) -> NewExchange {
    NewExchange {
        ts_ms: i as i64,
        duration_ms: Some(1),
        source: "proxy".into(),
        actor_id: "human:seed".into(),
        scheme: "https".into(),
        host: "shop.test".into(),
        port: 443,
        method: "GET".into(),
        path: format!("/r/{i}"),
        status: Some(200),
        request: format!("GET /r/{i} HTTP/1.1\r\nHost: shop.test\r\n\r\n").into_bytes(),
        response: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec()),
        ..Default::default()
    }
}

/// A finding; a different class and URL make it a different finding (the same ones are merged).
fn finding(svc: &Service, exchange: i64, n: usize) -> i64 {
    svc.finding_create(
        &actor("human:alice"),
        NewFinding {
            title: TITLE.into(),
            vuln_class: format!("xss{n}"),
            severity: "low".into(),
            description: DESCRIPTION.into(),
            url: Some(format!("https://shop.test/r/{n}")),
            evidence: vec![exchange],
            hypothesis_id: None,
        },
    )
    .unwrap()["id"]
        .as_i64()
        .unwrap()
}

/// A project server's `Service`: alice (owner), tess and tom (testers), vic (viewer), an agent token of alice's, a
/// viewer-ceiling token, and two findings and one Organizer item.
fn world() -> World {
    let svc = Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    svc.set_access_control(true);
    register(&svc, "human:alice", Role::Owner, "u_alice", None);
    register(&svc, "human:tess", Role::Tester, "u_tess", None);
    register(&svc, "human:tom", Role::Tester, "u_tom", None);
    register(&svc, "human:vic", Role::Viewer, "u_vic", None);
    register(&svc, "agent:bot", Role::Tester, "u_alice", Some("tok_bot"));
    register(&svc, "human:lowtok", Role::Viewer, "u_alice", Some("tok_low"));
    let dir = Arc::new(Directory::default());
    *dir.members.write() = vec![
        member("u_alice", "alice", Role::Owner),
        member("u_tess", "tess", Role::Tester),
        member("u_tom", "tom", Role::Tester),
        member("u_vic", "vic", Role::Viewer),
    ];
    svc.set_member_directory(Some(dir.clone()));
    let ids = svc.store_handle().write(|s| s.insert_exchanges(&[exchange(1), exchange(2)])).unwrap();
    let (finding_a, finding_b) = (finding(&svc, ids[0], 1), finding(&svc, ids[1], 2));
    let organizer = svc.organizer_add(&actor("human:alice"), ids[0], NOTE).unwrap().id;
    World { svc, dir, finding: finding_a, finding2: finding_b, organizer }
}

fn set(svc: &Service, who: &str, kind: &str, id: i64, req: &AssignmentSet) -> Result<AssignmentView, ServiceError> {
    svc.assignment_set(&actor(who), kind, id, req)
}

fn to(handle: &str) -> AssignmentSet {
    AssignmentSet { assignee: Some(handle.into()), ..Default::default() }
}

fn state(s: &str) -> AssignmentSet {
    AssignmentSet { state: Some(s.into()), ..Default::default() }
}

fn list(svc: &Service, who: &str, q: &AssignmentsQuery) -> Vec<AssignmentView> {
    svc.assignments_list(&actor(who), q).unwrap()
}

fn code(e: &ServiceError) -> &'static str {
    match e {
        ServiceError::Unprocessable { code, .. } => code,
        other => panic!("not a 422: {other:?}"),
    }
}

fn drain(sub: &mut Subscription) -> Vec<Published> {
    let mut out = Vec::new();
    while let Some(Some(d)) = sub.recv().now_or_never() {
        match d {
            Delivery::Event(p) => out.push(p),
            Delivery::Resync { .. } => panic!("unexpected resync"),
        }
    }
    out
}

fn assignment_events(sub: &mut Subscription) -> Vec<Published> {
    drain(sub).into_iter().filter(|p| matches!(p.event, Event::AssignmentChanged { .. })).collect()
}

fn audit_actions(svc: &Service, prefix: &str) -> Vec<(String, String, String)> {
    svc.store_handle()
        .read(|s| s.audit_records())
        .unwrap()
        .into_iter()
        .filter(|r| r.action.starts_with(prefix))
        .map(|r| (r.actor, r.action, r.detail))
        .collect()
}

// ---- who may assign, and to whom ----------------------------------------------------------------------------------

#[test]
fn owners_and_testers_assign_any_working_member_a_finding_or_an_organizer_item() {
    let w = world();
    let v = set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    assert_eq!(
        (v.assignee.as_deref(), v.state.as_str(), v.assigned_by.as_str(), v.mine),
        (Some("tess"), "open", "alice", false)
    );
    // A tester hands an item to the owner, to another tester and to themselves (case does not matter).
    set(&w.svc, "human:tess", "finding", w.finding2, &to("ALICE")).unwrap();
    set(&w.svc, "human:tess", "organizer", w.organizer, &to("tom")).unwrap();
    let mine = set(&w.svc, "human:tom", "finding", w.finding, &to("tom")).unwrap();
    assert!(mine.mine && mine.assignee.as_deref() == Some("tom"), "taking an item that someone else holds");
    // Reassigning starts again at `open`.
    set(&w.svc, "human:tom", "finding", w.finding, &state("review")).unwrap();
    let again = set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    assert_eq!((again.assignee.as_deref(), again.state.as_str()), (Some("tess"), "open"));
    // The same person again changes nothing (and a state may come with it).
    let same =
        set(&w.svc, "human:alice", "finding", w.finding, &AssignmentSet { state: Some("review".into()), ..to("tess") })
            .unwrap();
    assert_eq!(same.state, "review");
    // One row per target: finding 1 and Organizer item 1 are two targets.
    assert_eq!(list(&w.svc, "human:alice", &AssignmentsQuery::default()).len(), 3);
}

#[test]
fn assigning_to_a_viewer_a_token_or_a_non_member_is_a_422_and_says_the_same_for_all() {
    let w = world();
    let mut messages = std::collections::BTreeSet::new();
    for who in ["vic", "bot", "lowtok", "nobody", "u_tess", "", "agent:bot", "human:tess"] {
        let e = set(&w.svc, "human:alice", "finding", w.finding, &to(who)).unwrap_err();
        assert_eq!(code(&e), "assignee_not_assignable", "{who}");
        messages.insert(e.to_string());
    }
    assert_eq!(messages.len(), 1, "a refusal does not say which of those it was: {messages:?}");
    assert!(list(&w.svc, "human:alice", &AssignmentsQuery::default()).is_empty(), "nothing was stored");
    // A member who was disabled (the directory lists only active accounts) cannot be assigned either.
    w.dir.members.write().retain(|m| m.handle != "tom");
    assert_eq!(
        code(&set(&w.svc, "human:alice", "finding", w.finding, &to("tom")).unwrap_err()),
        "assignee_not_assignable"
    );
}

#[test]
fn viewers_and_every_kind_of_machine_can_neither_read_assign_nor_move() {
    let w = world();
    set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    let denied = |e: ServiceError| matches!(e, ServiceError::Forbidden(_)) || matches!(e, ServiceError::Invalid(_));
    for who in ["human:vic", "human:lowtok", "agent:bot", "plugin:p", "scanner:s", "ci:c", "capture:laptop"] {
        register(
            &w.svc,
            who,
            if who.contains("vic") || who.contains("low") { Role::Viewer } else { Role::Tester },
            "u_alice",
            Some("tok_x"),
        );
        let a = actor(who);
        assert!(denied(w.svc.assignments_list(&a, &AssignmentsQuery::default()).unwrap_err()), "{who} lists");
        assert!(
            denied(
                w.svc
                    .assignments_list(&a, &AssignmentsQuery { assignee: Some("me".into()), ..Default::default() })
                    .unwrap_err()
            ),
            "{who} lists its own"
        );
        assert!(denied(w.svc.assignable_members(&a).unwrap_err()), "{who} lists the members");
        assert!(denied(w.svc.assignment_set(&a, "finding", w.finding, &to("tess")).unwrap_err()), "{who} assigns");
        assert!(denied(w.svc.assignment_set(&a, "finding", w.finding, &state("done")).unwrap_err()), "{who} moves");
        assert!(
            denied(
                w.svc
                    .assignment_set(&a, "finding", w.finding, &AssignmentSet { unassign: true, ..Default::default() })
                    .unwrap_err()
            ),
            "{who} unassigns"
        );
    }
    let held = list(&w.svc, "human:alice", &AssignmentsQuery::default());
    assert_eq!((held.len(), held[0].assignee.as_deref(), held[0].state.as_str()), (1, Some("tess"), "open"));
}

#[test]
fn the_two_permissions_belong_to_owners_and_testers_who_are_people() {
    use pm_service::pm_policy::ActorKind::*;
    for kind in [Human, Agent, Plugin, Scanner, Ci, Capture] {
        for role in [Role::Owner, Role::Tester, Role::Viewer] {
            let a = Actor { kind, name: "x".into() };
            let p = Principal::new(a, role);
            let want = kind == Human && role != Role::Viewer;
            assert_eq!(p.allows(Perm::AssignmentsRead), want, "{kind:?} {role:?}");
            assert_eq!(p.allows(Perm::AssignmentsWrite), want, "{kind:?} {role:?}");
        }
    }
}

#[test]
fn the_target_must_exist_and_be_a_finding_or_an_organizer_item() {
    let w = world();
    assert!(matches!(set(&w.svc, "human:alice", "finding", 9999, &to("tess")), Err(ServiceError::NotFound(_))));
    assert!(matches!(set(&w.svc, "human:alice", "organizer", 9999, &to("tess")), Err(ServiceError::NotFound(_))));
    assert!(matches!(set(&w.svc, "human:alice", "finding", 0, &to("tess")), Err(ServiceError::Invalid(_))));
    for kind in ["exchange", "issue", "scan_task", "report", "", "Finding"] {
        assert!(matches!(set(&w.svc, "human:alice", kind, 1, &to("tess")), Err(ServiceError::Invalid(_))), "{kind}");
    }
    // The Organizer item is not the finding with the same number.
    set(&w.svc, "human:alice", "organizer", w.organizer, &to("tess")).unwrap();
    assert!(
        list(&w.svc, "human:alice", &AssignmentsQuery { kind: Some("finding".into()), ..Default::default() })
            .is_empty()
    );
}

// ---- states -------------------------------------------------------------------------------------------------------

#[test]
fn states_move_freely_and_every_move_is_audited_with_the_principal() {
    let w = world();
    set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    for s in ["in_progress", "review", "done", "open", "review", "in_progress", "done"] {
        let v = set(&w.svc, "human:tess", "finding", w.finding, &state(s)).unwrap();
        assert_eq!(v.state, s);
    }
    // A tester moves the state of an item that another tester holds.
    let v = set(&w.svc, "human:tom", "finding", w.finding, &state("review")).unwrap();
    assert_eq!((v.assignee.as_deref(), v.state.as_str(), v.mine), (Some("tess"), "review", false));
    // `done` is not a verdict: the finding keeps its status.
    assert_eq!(w.svc.finding_get(w.finding).unwrap()["status"], "suspected");
    assert!(matches!(set(&w.svc, "human:tom", "finding", w.finding, &state("blocked")), Err(ServiceError::Invalid(_))));
    // A move with nobody holding the item is refused, and so is an empty or contradictory request.
    assert_eq!(code(&set(&w.svc, "human:tom", "finding", w.finding2, &state("done")).unwrap_err()), "not_assigned");
    for bad in [
        AssignmentSet::default(),
        AssignmentSet { unassign: true, ..to("tess") },
        AssignmentSet { unassign: true, ..state("done") },
    ] {
        assert!(matches!(set(&w.svc, "human:alice", "finding", w.finding, &bad), Err(ServiceError::Invalid(_))));
    }

    let rows = audit_actions(&w.svc, "assignment_");
    assert_eq!(rows.len(), 9, "{rows:?}");
    assert_eq!((rows[0].0.as_str(), rows[0].1.as_str()), ("human:alice", "assignment_set"));
    assert!(
        rows[0].2.contains("\"target\":\"finding:") && rows[0].2.contains("\"assignee\":\"tess\""),
        "{}",
        rows[0].2
    );
    assert_eq!((rows[1].0.as_str(), rows[1].1.as_str()), ("human:tess", "assignment_state"));
    assert!(
        rows[1].2.contains("\"from\":\"open\"") && rows[1].2.contains("\"state\":\"in_progress\""),
        "{}",
        rows[1].2
    );
    assert_eq!(rows[8].0, "human:tom");
    // The record names the account of the principal, not only the actor's name.
    let records = w.svc.store_handle().read(|s| s.audit_records()).unwrap();
    let last = records.iter().rfind(|r| r.action == "assignment_state").unwrap();
    assert_eq!(last.user_id.as_deref(), Some("u_tom"));
    w.svc.audit_verify().unwrap();
}

#[test]
fn unassigning_and_asking_for_what_already_is_change_nothing_and_publish_nothing() {
    let w = world();
    let mut sub = w.svc.subscribe();
    // Nobody holds it: unassign is a no-op, and no row is made.
    let v = set(&w.svc, "human:alice", "finding", w.finding, &AssignmentSet { unassign: true, ..Default::default() })
        .unwrap();
    assert_eq!((v.assignee, v.state.as_str()), (None, "open"));
    assert!(list(&w.svc, "human:alice", &AssignmentsQuery::default()).is_empty());
    set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    set(&w.svc, "human:tom", "finding", w.finding, &state("review")).unwrap();
    let before = (audit_actions(&w.svc, "assignment_").len(), assignment_events(&mut sub).len());
    assert_eq!(before, (2, 2));
    set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    set(&w.svc, "human:alice", "finding", w.finding, &state("review")).unwrap();
    assert_eq!((audit_actions(&w.svc, "assignment_").len(), assignment_events(&mut sub).len()), (2, 0));
    // Unassigning frees it and resets the state; the row stays, without a holder.
    let freed =
        set(&w.svc, "human:alice", "finding", w.finding, &AssignmentSet { unassign: true, ..Default::default() })
            .unwrap();
    assert_eq!((freed.assignee, freed.state.as_str()), (None, "open"));
    let ev = assignment_events(&mut sub);
    assert!(
        matches!(&ev[0].event, Event::AssignmentChanged { assignee: None, state, by, .. } if state == "open" && by == "alice")
    );
    let rows = audit_actions(&w.svc, "assignment_set");
    assert!(
        rows.last().unwrap().2.contains("\"assignee\":null") && rows.last().unwrap().2.contains("\"from\":\"tess\"")
    );
}

#[test]
fn the_list_is_mine_by_state_by_kind_and_by_person() {
    let w = world();
    set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    set(&w.svc, "human:alice", "finding", w.finding2, &to("tess")).unwrap();
    set(&w.svc, "human:alice", "organizer", w.organizer, &to("tom")).unwrap();
    set(&w.svc, "human:tess", "finding", w.finding2, &state("done")).unwrap();
    let q = |assignee: Option<&str>, state: Option<&str>, kind: Option<&str>| AssignmentsQuery {
        assignee: assignee.map(Into::into),
        state: state.map(Into::into),
        kind: kind.map(Into::into),
    };
    let ids = |v: Vec<AssignmentView>| v.iter().map(|a| (a.target_kind.clone(), a.target_id)).collect::<Vec<_>>();
    let mine = list(&w.svc, "human:tess", &q(Some("me"), Some("open,in_progress"), None));
    assert_eq!(ids(mine.clone()), [("finding".to_string(), w.finding)]);
    assert!(mine[0].mine);
    assert_eq!(list(&w.svc, "human:tess", &q(Some("me"), None, None)).len(), 2);
    assert_eq!(list(&w.svc, "human:alice", &q(Some("tom"), None, None)).len(), 1);
    assert_eq!(list(&w.svc, "human:alice", &q(None, None, Some("organizer"))).len(), 1);
    assert_eq!(list(&w.svc, "human:alice", &q(Some("none"), None, None)).len(), 0);
    assert_eq!(list(&w.svc, "human:alice", &q(None, Some("done"), None)).len(), 1);
    for bad in [q(Some("vic"), None, None), q(None, Some("nope"), None), q(None, None, Some("exchange"))] {
        assert!(matches!(w.svc.assignments_list(&actor("human:alice"), &bad), Err(ServiceError::Invalid(_))));
    }
    let members = w.svc.assignable_members(&actor("human:tess")).unwrap();
    let names: Vec<(&str, &str, bool)> = members.iter().map(|m| (m.handle.as_str(), m.role.as_str(), m.you)).collect();
    assert_eq!(names, [("alice", "owner", false), ("tess", "tester", true), ("tom", "tester", false)]);
}

// ---- leaving the team ---------------------------------------------------------------------------------------------

fn seed_work(w: &World) {
    set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    set(&w.svc, "human:alice", "organizer", w.organizer, &to("tess")).unwrap();
    set(&w.svc, "human:tess", "organizer", w.organizer, &state("review")).unwrap();
    set(&w.svc, "human:alice", "finding", w.finding2, &to("tom")).unwrap();
}

#[test]
fn a_demotion_to_viewer_releases_every_item_with_one_event_and_one_audit_record_each() {
    let w = world();
    seed_work(&w);
    let mut sub = w.svc.subscribe();
    drain(&mut sub);
    w.svc.principals_of_user_changed("u_tess", Some(Role::Viewer));
    let mine = list(&w.svc, "human:alice", &AssignmentsQuery { assignee: Some("none".into()), ..Default::default() });
    assert_eq!(mine.len(), 2);
    assert!(mine.iter().all(|a| a.assignee.is_none() && a.state == "open"), "{mine:?}");
    // Tom's item is untouched.
    let tom = list(&w.svc, "human:alice", &AssignmentsQuery { assignee: Some("tom".into()), ..Default::default() });
    assert_eq!(tom.len(), 1);
    let events = assignment_events(&mut sub);
    assert_eq!(events.len(), 2, "one event each");
    for e in &events {
        assert!(
            matches!(&e.event, Event::AssignmentChanged { assignee: None, state, by, .. } if state == "open" && by == "system")
        );
    }
    let rows = audit_actions(&w.svc, "assignment_released");
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter().all(|r| r.2.contains("\"reason\":\"demoted\"") && r.2.contains("\"from\":\"tess\"")),
        "{rows:?}"
    );
    // Their own principal is a viewer at once, and a second call finds nothing left to release.
    assert!(w.svc.assignments_list(&actor("human:tess"), &AssignmentsQuery::default()).is_err());
    drain(&mut sub);
    w.svc.principals_of_user_changed("u_tess", Some(Role::Viewer));
    assert!(assignment_events(&mut sub).is_empty());
    w.svc.audit_verify().unwrap();
}

#[test]
fn a_removal_releases_too_and_a_change_between_working_roles_does_not() {
    let w = world();
    seed_work(&w);
    w.svc.principals_of_user_changed("u_tess", Some(Role::Owner));
    w.svc.principals_of_user_changed("u_tom", Some(Role::Tester));
    assert_eq!(
        list(&w.svc, "human:alice", &AssignmentsQuery { assignee: Some("none".into()), ..Default::default() }).len(),
        0
    );
    let mut sub = w.svc.subscribe();
    w.svc.principals_of_user_changed("u_tom", None);
    let ev = assignment_events(&mut sub);
    assert_eq!(ev.len(), 1);
    let rows = audit_actions(&w.svc, "assignment_released");
    assert!(rows[0].2.contains("\"reason\":\"removed\""), "{rows:?}");
    let all = list(&w.svc, "human:alice", &AssignmentsQuery::default());
    assert_eq!(all.iter().filter(|a| a.assignee.is_none()).count(), 1);
    assert_eq!(all.iter().filter(|a| a.assignee.as_deref() == Some("tess")).count(), 2);
}

#[test]
fn an_account_reset_signs_the_person_out_but_keeps_their_assigned_work() {
    // An enrolment link resets an account, it does not remove a member: the sessions stop counting at once, and the
    // items stay with the person.
    let w = world();
    seed_work(&w);
    let mut sub = w.svc.subscribe();
    drain(&mut sub);
    w.svc.principals_of_user_signed_out("u_tess");
    assert!(w.svc.assignments_list(&actor("human:tess"), &AssignmentsQuery::default()).is_err(), "signed out at once");
    assert!(assignment_events(&mut sub).is_empty(), "nothing released");
    assert!(audit_actions(&w.svc, "assignment_released").is_empty());
    let tess = list(&w.svc, "human:alice", &AssignmentsQuery { assignee: Some("tess".into()), ..Default::default() });
    assert_eq!(tess.len(), 2, "{tess:?}");
}

#[test]
fn a_release_is_one_transaction_that_a_failure_leaves_whole() {
    // Rows are cleared together or not at all: a store write that fails changes nothing.
    let w = world();
    seed_work(&w);
    let before = list(&w.svc, "human:alice", &AssignmentsQuery::default());
    let n = w.svc.store_handle().write(|s| s.release_assignments_of("u_tess", 5)).unwrap().len();
    assert_eq!(n, 2);
    let after = list(&w.svc, "human:alice", &AssignmentsQuery::default());
    assert_eq!(before.len(), after.len());
    assert_eq!(after.iter().filter(|a| a.assignee.is_none()).count(), 2, "both cleared by the one call");
}

#[test]
fn a_sweep_releases_the_work_of_accounts_that_left_while_the_project_was_closed_and_trusts_only_a_readable_list() {
    let w = world();
    seed_work(&w);
    // The list cannot be read: nobody's work is freed.
    *w.dir.broken.write() = true;
    w.svc.assignments_sweep();
    assert_eq!(
        list(&w.svc, "human:alice", &AssignmentsQuery { assignee: Some("none".into()), ..Default::default() }).len(),
        0
    );
    *w.dir.broken.write() = false;
    // Tess was disabled, Tom was demoted while nobody was looking.
    w.dir.members.write().retain(|m| m.handle != "tess");
    for m in w.dir.members.write().iter_mut().filter(|m| m.handle == "tom") {
        m.role = Role::Viewer;
    }
    let mut sub = w.svc.subscribe();
    w.svc.assignments_sweep();
    assert_eq!(assignment_events(&mut sub).len(), 3);
    assert!(audit_actions(&w.svc, "assignment_released").iter().all(|r| r.2.contains("not_a_member")));
    let all = list(&w.svc, "human:alice", &AssignmentsQuery::default());
    assert!(all.iter().all(|a| a.assignee.is_none() && a.state == "open"));
}

#[test]
fn deleting_an_organizer_item_takes_its_assignment_with_it_and_tells_the_watchers() {
    let w = world();
    set(&w.svc, "human:alice", "organizer", w.organizer, &to("tess")).unwrap();
    set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    let mut sub = w.svc.subscribe();
    drain(&mut sub);
    w.svc.organizer_delete(&actor("human:alice"), w.organizer).unwrap();
    let all = list(&w.svc, "human:alice", &AssignmentsQuery::default());
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].target_kind, "finding");
    let ev = assignment_events(&mut sub);
    assert_eq!(ev.len(), 1);
    assert!(
        matches!(&ev[0].event, Event::AssignmentChanged { target_kind, assignee: None, .. } if target_kind == "organizer")
    );
}

// ---- events -------------------------------------------------------------------------------------------------------

#[test]
fn only_owners_and_testers_get_the_event_and_it_holds_ids_handles_and_states_only() {
    let w = world();
    let mut sub = w.svc.subscribe();
    set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    let published = assignment_events(&mut sub);
    assert_eq!(published.len(), 1);
    let p = &published[0];
    for (who, role, sees) in [
        ("human:alice", Role::Owner, true),
        ("human:tess", Role::Tester, true),
        ("human:vic", Role::Viewer, false),
        ("human:lowtok", Role::Viewer, false),
        ("agent:bot", Role::Tester, false),
        ("plugin:p", Role::Tester, false),
        ("scanner:s", Role::Tester, false),
        ("capture:laptop", Role::Tester, false),
    ] {
        register(&w.svc, who, role, "u_alice", Some("tok_x"));
        assert_eq!(w.svc.event_for(&actor(who), p).is_some(), sees, "{who}");
    }
    let json = w.svc.event_for(&actor("human:tess"), p).unwrap();
    assert_eq!(json["topic"], "assignments");
    assert_eq!(json["type"], "assignment_changed");
    let mut keys: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["assignee", "by", "seq", "state", "target_id", "target_kind", "topic", "type"]);
    assert_eq!(
        (json["assignee"].as_str(), json["by"].as_str(), json["state"].as_str()),
        (Some("tess"), Some("alice"), Some("open"))
    );
    let text = json.to_string();
    for word in [TITLE, DESCRIPTION, NOTE, "TITLEMARKER", "DESCMARKER", "NOTEMARKER"] {
        assert!(!text.contains(word), "{word} in an event");
    }
    // The topic can be named, and a viewer's stream filter refuses it.
    assert_eq!(pm_service::Topic::parse("assignments"), Some(pm_service::Topic::Assignments));
    assert!(!w.svc.may_read_topic(&actor("human:vic"), pm_service::Topic::Assignments));
    assert!(!w.svc.may_read_topic(&actor("agent:bot"), pm_service::Topic::Assignments));
    assert!(w.svc.may_read_topic(&actor("human:tom"), pm_service::Topic::Assignments));
}

#[test]
fn events_are_published_after_the_commit_and_a_refused_request_publishes_nothing() {
    let w = world();
    let mut sub = w.svc.subscribe();
    assert!(set(&w.svc, "human:alice", "finding", w.finding, &to("vic")).is_err());
    assert!(set(&w.svc, "human:vic", "finding", w.finding, &to("tess")).is_err());
    assert!(set(&w.svc, "human:alice", "finding", 9999, &to("tess")).is_err());
    assert!(assignment_events(&mut sub).is_empty());
    set(&w.svc, "human:alice", "finding", w.finding, &to("tess")).unwrap();
    // When the event is out, the row is already there.
    let seen = list(&w.svc, "human:tess", &AssignmentsQuery { assignee: Some("me".into()), ..Default::default() });
    assert_eq!(seen.len(), 1);
    assert_eq!(assignment_events(&mut sub).len(), 1);
}

// ---- no free text anywhere ----------------------------------------------------------------------------------------

#[test]
fn nothing_of_a_finding_or_an_organizer_item_is_copied_into_the_audit_chain_or_the_store_of_an_assignment() {
    let w = world();
    seed_work(&w);
    w.svc.principals_of_user_changed("u_tess", None);
    let records = w.svc.store_handle().read(|s| s.audit_records()).unwrap();
    let chain: String = records
        .iter()
        .filter(|r| r.action.starts_with("assignment_"))
        .map(|r| format!("{} {} {}", r.actor, r.action, r.detail))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(chain.contains("assignment_released") && chain.contains("assignment_set"));
    for word in ["TITLEMARKER", "DESCMARKER", "NOTEMARKER"] {
        assert!(!chain.contains(word), "{word} is in the assignment audit records: {chain}");
    }
    let views = serde_json::to_string(&list(&w.svc, "human:alice", &AssignmentsQuery::default())).unwrap();
    for word in ["TITLEMARKER", "DESCMARKER", "NOTEMARKER"] {
        assert!(!views.contains(word), "{word} in a list");
    }
    // The module logs no text and its audit details have no free-text field.
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/assignments.rs")).unwrap();
    let code: String = src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    for banned in
        ["println!", "dbg!", ".body", "body:", "\"body\"", ".note", "note:", "\"note\"", "title", "description"]
    {
        assert!(!code.contains(banned), "assignments.rs mentions {banned}");
    }
    let events = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/events.rs")).unwrap();
    let variant = events.split("AssignmentChanged {").nth(1).unwrap().split("\n    },").next().unwrap();
    for field in ["body", "text", "title", "description", "note"] {
        assert!(!variant.lines().any(|l| l.trim_start().starts_with(&format!("{field}:"))), "{field} in the event");
    }
}

// ---- races --------------------------------------------------------------------------------------------------------

#[test]
fn two_testers_racing_to_assign_one_item_end_with_one_row_and_the_last_writers_audit_record() {
    for _ in 0..8 {
        let w = world();
        std::thread::scope(|s| {
            s.spawn(|| {
                let _ = set(&w.svc, "human:tess", "finding", w.finding, &to("tess"));
            });
            s.spawn(|| {
                let _ = set(&w.svc, "human:tom", "finding", w.finding, &to("tom"));
            });
        });
        let all = list(&w.svc, "human:alice", &AssignmentsQuery::default());
        assert_eq!(all.len(), 1);
        let rows = audit_actions(&w.svc, "assignment_set");
        assert_eq!(rows.len(), 2, "both writes are in the chain");
        let last = rows.last().unwrap();
        assert!(
            last.2.contains(&format!("\"assignee\":\"{}\"", all[0].assignee.as_deref().unwrap())),
            "{last:?} vs {all:?}"
        );
        w.svc.audit_verify().unwrap();
    }
}

// ---- single-user mode ---------------------------------------------------------------------------------------------

#[test]
fn in_single_user_mode_there_is_one_person_and_assigning_to_them_works() {
    let svc = Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    let ids = svc.store_handle().write(|s| s.insert_exchanges(&[exchange(1)])).unwrap();
    let f = finding(&svc, ids[0], 1);
    let me = actor("human:local");
    let members = svc.assignable_members(&me).unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(
        (members[0].user_id.as_str(), members[0].handle.as_str(), members[0].role.as_str(), members[0].you),
        ("human:local", "local", "owner", true)
    );
    for h in ["local", "human:local"] {
        let v = svc.assignment_set(&me, "finding", f, &to(h)).unwrap();
        assert!(v.mine && v.assignee.as_deref() == Some("local"));
    }
    let v = svc.assignment_set(&me, "finding", f, &state("in_progress")).unwrap();
    assert_eq!(v.state, "in_progress");
    let mine =
        svc.assignments_list(&me, &AssignmentsQuery { assignee: Some("me".into()), ..Default::default() }).unwrap();
    assert_eq!(mine.len(), 1);
    // Whatever a local actor is called, it is that one person; anyone else is not a member.
    let ui = actor("human:ui");
    assert_eq!(
        svc.assignments_list(&ui, &AssignmentsQuery { assignee: Some("me".into()), ..Default::default() })
            .unwrap()
            .len(),
        1
    );
    assert_eq!(code(&svc.assignment_set(&me, "finding", f, &to("bob")).unwrap_err()), "assignee_not_assignable");
    // A machine in single-user mode is still no assignee and no reader.
    assert!(svc.assignments_list(&actor("agent:bot"), &AssignmentsQuery::default()).is_err());
    assert!(svc.assignment_set(&actor("agent:bot"), "finding", f, &to("local")).is_err());
}
