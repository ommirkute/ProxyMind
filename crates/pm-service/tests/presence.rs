//! ADR-0025 step 3: presence, in the service layer: the entry lives as long as its stream (the guard), the sweep removes
//! what stopped being stamped, two tabs are one row, the fixed page list, who may use presence at all, the per-person
//! opt-out and the owner's switch, the limits, and the coalesced `presence` event. Time is the hub's own clock, moved by
//! the test, so nothing here waits for 30 real seconds.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;
use parking_lot::RwLock;
use pm_service::access::{Perm, Principal, Role};
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::Store;
use pm_service::{
    Delivery, Event, Member, MemberDirectory, PRESENCE_ENTRIES_MAX, PRESENCE_PAGES, PRESENCE_STALE,
    PRESENCE_STREAMS_PER_PERSON, PresenceGuard, PresenceObject, PresenceRow, PresenceUpdate, Published, Service,
    ServiceError, Subscription, Topic,
};
use serde_json::json;

const ROE: &str = "version: 1\nscope:\n  include: [\"https://shop.test/\"]\n";

/// The accounts of the project as the host's directory answers, with the people who turned sharing off.
#[derive(Default)]
struct Directory {
    members: RwLock<Vec<Member>>,
    opted_out: RwLock<HashSet<String>>,
}

impl MemberDirectory for Directory {
    fn members(&self, _project: &str) -> Vec<Member> {
        self.members.read().clone()
    }

    fn shares_presence(&self, user_id: &str) -> bool {
        !self.opted_out.read().contains(user_id)
    }
}

struct World {
    svc: Service,
    dir: Arc<Directory>,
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

/// A project server's `Service`: alice (owner), tess and tom (testers), vic (viewer), an agent token and a viewer-ceiling
/// token of alice's.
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
    World { svc, dir }
}

fn open(svc: &Service, who: &str) -> PresenceGuard {
    svc.presence_open(&actor(who)).unwrap().expect("an entry was made")
}

fn update(id: &str, page: Option<&str>, object: Option<(&str, i64)>) -> PresenceUpdate {
    PresenceUpdate {
        presence_id: id.into(),
        page: page.map(Into::into),
        object: object.map(|(kind, id)| PresenceObject { kind: kind.into(), id }),
    }
}

fn view(svc: &Service, who: &str, g: &PresenceGuard, page: &str, object: Option<(&str, i64)>) {
    svc.presence_set(&actor(who), &update(g.id(), Some(page), object)).unwrap();
}

fn rows(svc: &Service, who: &str) -> Vec<PresenceRow> {
    svc.presence_list(&actor(who)).unwrap().rows
}

fn code(e: &ServiceError) -> &'static str {
    match e {
        ServiceError::Unprocessable { code, .. } => code,
        other => panic!("not a 422 or 429: {other:?}"),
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

/// The `(user, names of the pages)` of each presence event waiting on the subscription.
fn presence_events(sub: &mut Subscription) -> Vec<(String, Vec<String>)> {
    drain(sub)
        .into_iter()
        .filter_map(|p| match p.event {
            Event::PresenceChanged { user, views, .. } => Some((user, views.into_iter().map(|v| v.page).collect())),
            _ => None,
        })
        .collect()
}

fn pages(r: &PresenceRow) -> Vec<&str> {
    r.views.iter().map(|v| v.page.as_str()).collect()
}

// ---- the entry lives as long as its stream ------------------------------------------------------------------------

#[test]
fn presence_appears_when_a_stream_opens_and_says_its_view_and_disappears_when_it_closes() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let tess = open(&w.svc, "human:tess");
    assert!(tess.id().starts_with("pr_"));
    assert!(rows(&w.svc, "human:alice").is_empty(), "a tab that has not said its view shows nothing yet");
    assert!(presence_events(&mut sub).is_empty());

    view(&w.svc, "human:tess", &tess, "findings", Some(("finding", 12)));
    let r = rows(&w.svc, "human:alice");
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].user.as_str(), r[0].name.as_str(), r[0].you), ("u_tess", "tess", false));
    assert_eq!(pages(&r[0]), ["findings"]);
    assert_eq!(r[0].views[0].object, Some(PresenceObject { kind: "finding".into(), id: 12 }));
    assert!(rows(&w.svc, "human:tess")[0].you, "a row says which one is the caller");
    assert_eq!(presence_events(&mut sub), [("u_tess".to_string(), vec!["findings".to_string()])]);

    // The stream ends: the guard's drop removes the entry and says the person left.
    drop(tess);
    assert!(rows(&w.svc, "human:alice").is_empty());
    assert_eq!(presence_events(&mut sub), [("u_tess".to_string(), Vec::<String>::new())]);
    assert_eq!(w.svc.presence_entries(), 0);
}

#[test]
fn a_stream_that_stopped_waking_is_swept_after_thirty_seconds_and_one_that_kept_waking_stays() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let (tess, tom) = (open(&w.svc, "human:tess"), open(&w.svc, "human:tom"));
    view(&w.svc, "human:tess", &tess, "history", None);
    view(&w.svc, "human:tom", &tom, "replay", None);
    let _ = presence_events(&mut sub);

    w.svc.presence_advance_clock(PRESENCE_STALE - Duration::from_secs(10));
    assert!(w.svc.presence_tick(&actor("human:tess"), tess.id()), "tess's stream woke: stamped");
    assert_eq!(w.svc.presence_sweep_now(), 0, "nothing is thirty seconds old yet");
    w.svc.presence_advance_clock(Duration::from_secs(15));
    // Tom's stream stopped waking 35 s ago, tess's 15 s ago.
    assert_eq!(w.svc.presence_sweep_now(), 1);
    let r = rows(&w.svc, "human:alice");
    assert_eq!(r.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["tess"]);
    assert_eq!(presence_events(&mut sub), [("u_tom".to_string(), Vec::<String>::new())]);
    assert!(!w.svc.presence_tick(&actor("human:tom"), tom.id()), "a swept entry is not brought back by a late wake");
    assert!(w.svc.presence_tick(&actor("human:tess"), tess.id()));
    // The guard of the swept entry going away later is harmless.
    drop(tom);
    assert_eq!(rows(&w.svc, "human:alice").len(), 1);
}

#[test]
fn the_sweep_runs_by_itself_when_a_stream_wakes_or_the_list_is_read() {
    let w = world();
    let (tess, tom) = (open(&w.svc, "human:tess"), open(&w.svc, "human:tom"));
    view(&w.svc, "human:tess", &tess, "history", None);
    view(&w.svc, "human:tom", &tom, "replay", None);
    w.svc.presence_advance_clock(Duration::from_secs(60));
    // Both were stale; the first wake swept them, and tess's stamp came too late.
    assert!(!w.svc.presence_tick(&actor("human:tess"), tess.id()));
    assert!(rows(&w.svc, "human:alice").is_empty());
    assert_eq!(w.svc.presence_entries(), 0);
}

#[test]
fn two_tabs_of_one_person_are_one_row_with_two_views_and_one_remains_after_one_closes() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let (a, b) = (open(&w.svc, "human:tess"), open(&w.svc, "human:tess"));
    assert_ne!(a.id(), b.id(), "one presence id per tab");
    view(&w.svc, "human:tess", &a, "findings", Some(("finding", 12)));
    view(&w.svc, "human:tess", &b, "history", Some(("exchange", 455)));
    let r = rows(&w.svc, "human:alice");
    assert_eq!(r.len(), 1, "one row per person");
    assert_eq!(pages(&r[0]), ["findings", "history"], "in the order the tabs opened");
    // A hidden tab ("away") shows no view; the person is still there through the other.
    w.svc.presence_set(&actor("human:tess"), &update(b.id(), None, None)).unwrap();
    assert_eq!(pages(&rows(&w.svc, "human:alice")[0]), ["findings"]);
    w.svc.presence_advance_clock(Duration::from_millis(1100));
    w.svc.presence_set(&actor("human:tess"), &update(b.id(), Some("history"), Some(("exchange", 455)))).unwrap();
    assert_eq!(rows(&w.svc, "human:alice")[0].views.len(), 2);

    drop(a);
    let r = rows(&w.svc, "human:alice");
    assert_eq!((r.len(), pages(&r[0])), (1, vec!["history"]), "still present through the other tab");
    drop(b);
    assert!(rows(&w.svc, "human:alice").is_empty());
    let last = presence_events(&mut sub).pop().expect("an event");
    assert_eq!(last, ("u_tess".to_string(), Vec::new()), "and now they left");
}

// ---- what a view may say ------------------------------------------------------------------------------------------

#[test]
fn only_the_fixed_pages_and_object_kinds_are_accepted_and_no_url_or_title_gets_in() {
    let w = world();
    let g = open(&w.svc, "human:tess");
    // Every page of the list is accepted (one tab, so move the clock between the updates to stay under the rate limit).
    for page in PRESENCE_PAGES {
        w.svc.presence_set(&actor("human:tess"), &update(g.id(), Some(page), None)).unwrap();
        w.svc.presence_advance_clock(Duration::from_secs(3));
    }
    for bad in
        ["https://shop.test/admin?q=secret", "/findings/12", "Findings", "account", "", "x".repeat(10_000).as_str()]
    {
        let e = w.svc.presence_set(&actor("human:tess"), &update(g.id(), Some(bad), None)).unwrap_err();
        assert_eq!(code(&e), "presence_page", "{bad:?}");
        assert!(!e.to_string().contains("secret") && e.to_string().len() < 200, "the text is not echoed: {e}");
    }
    for object in [("url", 1), ("exchange", 0), ("finding", -1), ("host", 5)] {
        let e = w.svc.presence_set(&actor("human:tess"), &update(g.id(), Some("history"), Some(object))).unwrap_err();
        assert_eq!(code(&e), "presence_object", "{object:?}");
    }
    let e = w.svc.presence_set(&actor("human:tess"), &update(g.id(), None, Some(("exchange", 1)))).unwrap_err();
    assert_eq!(code(&e), "presence_object");
    let long_id = "p".repeat(500);
    assert_eq!(
        code(&w.svc.presence_set(&actor("human:tess"), &update(&long_id, None, None)).unwrap_err()),
        "presence_id"
    );
    // The request type refuses any key it does not know: a URL or a title has no field to go in.
    for extra in ["url", "title", "path", "host", "query", "search"] {
        let body = json!({ "presence_id": g.id(), "page": "history", extra: "https://shop.test/x" });
        assert!(serde_json::from_value::<PresenceUpdate>(body).is_err(), "{extra}");
    }
    let nested =
        json!({ "presence_id": g.id(), "page": "history", "object": { "kind": "exchange", "id": 1, "title": "t" } });
    assert!(serde_json::from_value::<PresenceUpdate>(nested).is_err());
    // None of that changed what is shown: the last good page.
    assert_eq!(pages(&rows(&w.svc, "human:alice")[0]), [*PRESENCE_PAGES.last().unwrap()]);
}

#[test]
fn another_persons_presence_id_and_an_unknown_one_are_the_same_not_found() {
    let w = world();
    let tess = open(&w.svc, "human:tess");
    let e = w.svc.presence_set(&actor("human:tom"), &update(tess.id(), Some("history"), None)).unwrap_err();
    assert!(matches!(e, ServiceError::NotFound(_)), "{e:?}");
    let e = w.svc.presence_set(&actor("human:tom"), &update("pr_000000000000000000000000", Some("history"), None));
    assert!(matches!(e, Err(ServiceError::NotFound(_))));
    assert!(rows(&w.svc, "human:alice").is_empty(), "tom's attempt changed nothing of tess's");
}

// ---- who ----------------------------------------------------------------------------------------------------------

#[test]
fn viewers_agents_and_viewer_tokens_neither_appear_nor_see_and_get_no_event() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let tess = open(&w.svc, "human:tess");
    view(&w.svc, "human:tess", &tess, "findings", None);

    for who in ["human:vic", "agent:bot", "human:lowtok"] {
        let a = actor(who);
        assert!(!w.svc.may_read_topic(&a, Topic::Presence), "{who}");
        assert!(matches!(w.svc.presence_open(&a), Err(ServiceError::Forbidden(_))), "{who} opens");
        assert!(matches!(w.svc.presence_list(&a), Err(ServiceError::Forbidden(_))), "{who} lists");
        assert!(matches!(
            w.svc.presence_set(&a, &update(tess.id(), Some("history"), None)),
            Err(ServiceError::Forbidden(_))
        ));
    }
    assert!(!w.svc.principal_of(&actor("human:vic")).allows(Perm::PresenceUse));
    // The event itself: owners and testers get it, nobody else, however it is asked for.
    let published = drain(&mut sub);
    let ev = published.iter().find(|p| p.topic == Topic::Presence).expect("a presence event");
    for who in ["human:alice", "human:tess", "human:tom"] {
        assert!(w.svc.event_for(&actor(who), ev).is_some(), "{who} gets it");
    }
    for who in ["human:vic", "agent:bot", "human:lowtok"] {
        assert!(w.svc.event_for(&actor(who), ev).is_none(), "{who} must not");
    }
    // Nothing a plugin, scanner or capture actor is either.
    for who in ["plugin:p", "scanner:s", "pipeline:ci"] {
        if let Ok(a) = Actor::parse(who) {
            register(&w.svc, who, Role::Tester, "u_alice", Some("tok_x"));
            assert!(!w.svc.may_read_topic(&a, Topic::Presence), "{who}");
        }
    }
    // A viewer who was a tester before disappears with the demotion, and their stream's wake says so.
    let tom = open(&w.svc, "human:tom");
    view(&w.svc, "human:tom", &tom, "replay", None);
    assert_eq!(rows(&w.svc, "human:alice").len(), 2);
    w.svc.principals_of_user_changed("u_tom", Some(Role::Viewer));
    assert_eq!(rows(&w.svc, "human:alice").iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["tess"]);
    assert!(!w.svc.presence_tick(&actor("human:tom"), tom.id()));
    let left = presence_events(&mut sub);
    assert!(left.contains(&("u_tom".to_string(), Vec::new())), "{left:?}");
}

#[test]
fn a_person_who_may_no_longer_use_presence_is_taken_out_at_their_streams_next_wake() {
    let w = world();
    let tess = open(&w.svc, "human:tess");
    view(&w.svc, "human:tess", &tess, "findings", None);
    // The registered role drops without the membership hook (a token ceiling, a refreshed session).
    register(&w.svc, "human:tess", Role::Viewer, "u_tess", None);
    assert!(!w.svc.presence_tick(&actor("human:tess"), tess.id()));
    assert!(rows(&w.svc, "human:alice").is_empty());
}

#[test]
fn single_user_mode_has_no_hub() {
    let svc = Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    let me = Actor::parse("human:local").unwrap();
    assert!(svc.presence_open(&me).unwrap().is_none(), "no entry, so `hello` says null");
    let l = svc.presence_list(&me).unwrap();
    assert!(!l.state.enabled && l.rows.is_empty());
    assert!(matches!(svc.presence_set(&me, &update("pr_x", Some("history"), None)), Err(ServiceError::NotFound(_))));
    assert_eq!(svc.presence_entries(), 0);
}

// ---- opt-out and the owner's switch -------------------------------------------------------------------------------

#[test]
fn a_person_who_opted_out_makes_no_entry_and_sends_no_event() {
    let w = world();
    let mut sub = w.svc.subscribe();
    w.dir.opted_out.write().insert("u_tess".into());
    assert!(w.svc.presence_open(&actor("human:tess")).unwrap().is_none(), "the stream opens, but no entry is made");
    let tom = open(&w.svc, "human:tom");
    view(&w.svc, "human:tom", &tom, "history", None);
    let r = rows(&w.svc, "human:tom");
    assert_eq!(r.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["tom"], "tess is not shown");
    assert!(presence_events(&mut sub).iter().all(|(u, _)| u != "u_tess"));
    assert_eq!(w.svc.presence_entries(), 1);
}

#[test]
fn turning_sharing_off_while_a_stream_is_open_removes_the_person_at_once() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let tess = open(&w.svc, "human:tess");
    view(&w.svc, "human:tess", &tess, "findings", None);
    let _ = presence_events(&mut sub);
    w.dir.opted_out.write().insert("u_tess".into());
    w.svc.presence_pref_changed("u_tess", false);
    assert!(rows(&w.svc, "human:alice").is_empty());
    assert_eq!(presence_events(&mut sub), [("u_tess".to_string(), Vec::<String>::new())]);
    // Turning it on again does not make an entry for a stream that is already open: the next stream does.
    w.dir.opted_out.write().remove("u_tess");
    w.svc.presence_pref_changed("u_tess", true);
    assert_eq!(w.svc.presence_entries(), 0);
    assert!(w.svc.presence_open(&actor("human:tess")).unwrap().is_some());
}

#[test]
fn the_owner_switch_turns_presence_off_for_everyone_and_back_on_for_new_streams() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let (tess, tom) = (open(&w.svc, "human:tess"), open(&w.svc, "human:tom"));
    view(&w.svc, "human:tess", &tess, "findings", None);
    view(&w.svc, "human:tom", &tom, "replay", None);
    assert!(w.svc.presence_list(&actor("human:alice")).unwrap().state.enabled, "three working members: on by default");
    let _ = presence_events(&mut sub);

    // Testers and viewers cannot; an agent cannot either.
    for who in ["human:tess", "human:vic", "agent:bot"] {
        assert!(w.svc.presence_settings_set(&actor(who), false).is_err(), "{who}");
    }
    let state = w.svc.presence_settings_set(&actor("human:alice"), false).unwrap();
    assert!((state.enabled, state.set) == (false, Some(false)));
    assert!(rows(&w.svc, "human:tess").is_empty());
    let mut left = presence_events(&mut sub);
    left.sort();
    assert_eq!(left, [("u_tess".to_string(), Vec::new()), ("u_tom".to_string(), Vec::new())]);
    assert!(w.svc.presence_open(&actor("human:tess")).unwrap().is_none(), "the stream opens, no entry");
    assert!(
        matches!(
            w.svc.presence_set(&actor("human:tess"), &update(tess.id(), Some("history"), None)),
            Err(ServiceError::NotFound(_))
        ),
        "the old id is gone"
    );
    assert!(!w.svc.presence_list(&actor("human:tess")).unwrap().state.enabled);
    // The switch is audited with the principal (an owner), and presence updates are not audited at all.
    let records = w.svc.store_handle().read(|s| s.audit_records()).unwrap();
    let set: Vec<_> = records.iter().filter(|r| r.action == "presence_project_set").collect();
    assert_eq!(set.len(), 1);
    assert!(set[0].actor.contains("alice") && set[0].detail.contains("false"), "{:?}", set[0]);
    assert_eq!(records.iter().filter(|r| r.action.contains("presence")).count(), 1, "only the switch is audited");

    w.svc.presence_settings_set(&actor("human:alice"), true).unwrap();
    assert!(w.svc.presence_open(&actor("human:tess")).unwrap().is_some());
    w.svc.audit_verify().unwrap();
}

#[test]
fn by_default_presence_is_on_once_the_project_has_two_working_members() {
    let w = world();
    *w.dir.members.write() = vec![member("u_alice", "alice", Role::Owner), member("u_vic", "vic", Role::Viewer)];
    let l = w.svc.presence_list(&actor("human:alice")).unwrap();
    assert_eq!((l.state.enabled, l.state.set), (false, None), "one working member: nobody to be present with");
    assert!(w.svc.presence_open(&actor("human:alice")).unwrap().is_none());
    w.dir.members.write().push(member("u_tess", "tess", Role::Tester));
    assert!(w.svc.presence_list(&actor("human:alice")).unwrap().state.enabled);
    // An owner's choice beats the default either way.
    w.svc.presence_settings_set(&actor("human:alice"), true).unwrap();
    w.dir.members.write().truncate(1);
    assert_eq!(w.svc.presence_list(&actor("human:alice")).unwrap().state.set, Some(true));
    assert!(w.svc.presence_list(&actor("human:alice")).unwrap().state.enabled);
}

// ---- limits -------------------------------------------------------------------------------------------------------

#[test]
fn a_tab_may_update_twice_a_second_and_a_person_thirty_times_a_minute() {
    let w = world();
    let g = open(&w.svc, "human:tess");
    let go = |page: &str| w.svc.presence_set(&actor("human:tess"), &update(g.id(), Some(page), None));
    go("history").unwrap();
    go("findings").unwrap();
    assert_eq!(code(&go("replay").unwrap_err()), "presence_rate", "a third in the same second");
    w.svc.presence_advance_clock(Duration::from_millis(1100));
    go("replay").unwrap();
    // Thirty in a minute, whatever tab they come from; the refused ones are not counted.
    let h = open(&w.svc, "human:tess");
    let mut accepted = 3;
    let mut refused_at = None;
    for i in 0..40 {
        let tab = if i % 2 == 0 { &g } else { &h };
        match w.svc.presence_set(&actor("human:tess"), &update(tab.id(), Some("history"), None)) {
            Ok(()) => accepted += 1,
            Err(e) => {
                assert_eq!(code(&e), "presence_rate");
                refused_at.get_or_insert(accepted);
            }
        }
        w.svc.presence_advance_clock(Duration::from_millis(600));
    }
    assert_eq!(refused_at, Some(30), "the 31st update inside a minute was the first refused");
    w.svc.presence_advance_clock(Duration::from_secs(61));
    go("history").unwrap();
    // Another person has a window of their own.
    let tom = open(&w.svc, "human:tom");
    view(&w.svc, "human:tom", &tom, "history", None);
}

#[test]
fn eight_streams_a_person_and_two_hundred_entries_a_project_hold() {
    let w = world();
    let mut mine: Vec<PresenceGuard> = (0..PRESENCE_STREAMS_PER_PERSON).map(|_| open(&w.svc, "human:tess")).collect();
    let e = w.svc.presence_open(&actor("human:tess")).unwrap_err();
    assert_eq!(code(&e), "presence_streams");
    drop(mine.pop());
    mine.push(open(&w.svc, "human:tess"));
    // Other people still can; fill the project with many testers.
    let mut crowd = Vec::new();
    let mut n = 0;
    while w.svc.presence_entries() < PRESENCE_ENTRIES_MAX {
        let (id, user) = (format!("human:p{n}"), format!("u_p{n}"));
        register(&w.svc, &id, Role::Tester, &user, None);
        for _ in 0..PRESENCE_STREAMS_PER_PERSON.min(PRESENCE_ENTRIES_MAX - w.svc.presence_entries()) {
            crowd.push(open(&w.svc, &id));
        }
        n += 1;
    }
    assert_eq!(w.svc.presence_entries(), PRESENCE_ENTRIES_MAX);
    let e = w.svc.presence_open(&actor("human:tom")).unwrap_err();
    assert_eq!(code(&e), "presence_full");
    drop(crowd.pop());
    assert!(w.svc.presence_open(&actor("human:tom")).is_ok(), "room again once an entry goes");
}

// ---- the event ----------------------------------------------------------------------------------------------------

#[tokio::test]
async fn changes_are_coalesced_to_one_event_per_person_per_window_and_the_last_state_arrives() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let tabs: Vec<PresenceGuard> = (0..4).map(|_| open(&w.svc, "human:tess")).collect();
    for (i, t) in tabs.iter().enumerate() {
        view(&w.svc, "human:tess", t, PRESENCE_PAGES[i], None);
    }
    // Four updates in a burst: the first went out at once, the newest held one comes when the window ends. Wait for the
    // condition (an event that shows all four tabs), not for a time.
    let mut got = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let d = tokio::time::timeout(left, sub.recv()).await.expect("the final state arrives").expect("a delivery");
        if let Delivery::Event(p) = d
            && let Event::PresenceChanged { views, .. } = p.event
        {
            let done = views.len() == 4;
            got.push(views.len());
            if done {
                break;
            }
        }
    }
    assert_eq!(got.first(), Some(&1), "the first change is not delayed");
    assert!(got.len() <= 2, "the burst was coalesced: {got:?}");
    // Nothing more follows for the same state.
    assert!(presence_events(&mut sub).is_empty());
}

#[tokio::test]
async fn the_event_names_a_person_pages_and_ids_and_nothing_else_and_the_hub_empties_when_the_project_closes() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let tess = open(&w.svc, "human:tess");
    view(&w.svc, "human:tess", &tess, "findings", Some(("finding", 12)));
    let p = drain(&mut sub).into_iter().find(|p| p.topic == Topic::Presence).unwrap();
    let v = w.svc.event_for(&actor("human:alice"), &p).unwrap();
    assert_eq!(
        v,
        json!({
            "type": "presence_changed", "user": "u_tess", "name": "tess", "seq": p.seq, "topic": "presence",
            "views": [{ "page": "findings", "object": { "kind": "finding", "id": 12 } }]
        })
    );
    let w = Arc::new(w);
    // Closing the project says everyone left and empties the hub.
    let svc = Arc::new(Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap());
    svc.set_access_control(true);
    register(&svc, "human:tess", Role::Tester, "u_tess", None);
    register(&svc, "human:alice", Role::Owner, "u_alice", None);
    svc.set_member_directory(Some(w.dir.clone()));
    let mut sub = svc.subscribe();
    let g = open(&svc, "human:tess");
    view(&svc, "human:tess", &g, "history", None);
    let _ = drain(&mut sub);
    svc.shutdown().await;
    assert_eq!(svc.presence_entries(), 0);
    assert!(presence_events(&mut sub).contains(&("u_tess".to_string(), Vec::new())));
    // A hub belongs to its own project: the first one still shows tess.
    assert_eq!(rows(&w.svc, "human:alice").len(), 1);
    drop(g);
}

// ---- nothing is stored --------------------------------------------------------------------------------------------

#[test]
fn presence_creates_no_table_and_writes_nothing_to_the_project_file() {
    let dir = std::env::temp_dir().join(format!(
        "pm-presence-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("p.pmproj");
    let tables = |p: &std::path::Path| -> Vec<String> {
        let conn = rusqlite::Connection::open(p).unwrap();
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .unwrap();
        stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    let svc = Service::new(Store::open(&path).unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    let before = tables(&path);
    assert!(before.iter().all(|t| !t.contains("presence")), "{before:?}");
    svc.set_access_control(true);
    register(&svc, "human:tess", Role::Tester, "u_tess_marker", None);
    register(&svc, "human:tom", Role::Tester, "u_tom", None);
    let members = Arc::new(Directory::default());
    *members.members.write() =
        vec![member("u_tess_marker", "tess", Role::Tester), member("u_tom", "tom", Role::Tester)];
    svc.set_member_directory(Some(members));
    let g = open(&svc, "human:tess");
    let id = g.id().to_string();
    view(&svc, "human:tess", &g, "findings", Some(("finding", 12)));
    svc.presence_advance_clock(Duration::from_secs(60));
    svc.presence_sweep_now();
    drop(g);
    let text = svc.store_handle().read(|s| s.all_text()).unwrap();
    assert!(!text.contains(&id) && !text.contains("u_tess_marker"), "presence reached the project file");
    assert_eq!(tables(&path), before, "a table appeared");
    let actions: Vec<String> =
        svc.store_handle().read(|s| s.audit_records()).unwrap().into_iter().map(|r| r.action).collect();
    assert!(actions.iter().all(|a| !a.contains("presence")), "presence updates are not audited: {actions:?}");
    drop(svc);
    let _ = std::fs::remove_dir_all(&dir);
}
