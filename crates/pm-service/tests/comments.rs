//! ADR-0025 step 1: comments on exchanges, findings and scanner leads, in the service layer: who may write and read what,
//! the audience rule, redaction at write and at read, wrapping for agents, limits, revisions, tombstones and purge, the
//! audit chain, mentions, events (after commit, by role and scope) and single-user mode.

use std::sync::Arc;

use futures_util::FutureExt;
use pm_service::access::{Principal, Role};
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::{NewComment, NewExchange, Store};
use pm_service::{
    CommentCheckRequest, CommentCountsQuery, CommentEdit, CommentView, CommentsQuery, Delivery, Event, Member,
    MemberDirectory, NewCommentRequest, NewFinding, Published, ScanFilter, Service, ServiceError, Subscription,
};

const ROE: &str = "version: 1\nscope:\n  include: [\"https://shop.test/\"]\n";
const SECRET: &str = "S3cretPassw0rdValue99";

struct World {
    svc: Service,
    exchange: i64,
    far_exchange: i64,
    finding: i64,
}

fn actor(id: &str) -> Actor {
    Actor::parse(id).unwrap()
}

fn exchange(host: &str, i: usize) -> NewExchange {
    NewExchange {
        ts_ms: i as i64,
        duration_ms: Some(1),
        source: "proxy".into(),
        actor_id: "human:seed".into(),
        scheme: "https".into(),
        host: host.into(),
        port: 443,
        method: "GET".into(),
        path: format!("/r/{i}"),
        status: Some(200),
        request: format!("GET /r/{i} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
        response: Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>ok</html>".to_vec()),
        ..Default::default()
    }
}

fn register(svc: &Service, id: &str, role: Role, user: &str, token: Option<&str>) {
    let mut p = Principal::new(actor(id), role);
    p.account_role = Some(role);
    p.user_id = Some(user.into());
    p.token_id = token.map(Into::into);
    svc.register_principal(&p);
}

/// A project server's `Service`: alice (owner), tess and tom (testers), vic and val (viewers), an agent token of alice's
/// (tester), a second agent token and a viewer-ceiling token.
fn world() -> World {
    let svc = Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    svc.set_access_control(true);
    register(&svc, "human:alice", Role::Owner, "u_alice", None);
    register(&svc, "human:tess", Role::Tester, "u_tess", None);
    register(&svc, "human:tom", Role::Tester, "u_tom", None);
    register(&svc, "human:vic", Role::Viewer, "u_vic", None);
    register(&svc, "human:val", Role::Viewer, "u_val", None);
    register(&svc, "agent:bot", Role::Tester, "u_alice", Some("tok_bot"));
    register(&svc, "agent:bot2", Role::Tester, "u_bob", Some("tok_bot2"));
    register(&svc, "agent:lowbot", Role::Viewer, "u_alice", Some("tok_low"));
    let ids = svc
        .store_handle()
        .write(|s| {
            s.insert_exchanges(&[exchange("shop.test", 1), exchange("far.example", 2), exchange("shop.test", 3)])
        })
        .unwrap();
    let finding = svc
        .finding_create(
            &actor("human:alice"),
            NewFinding {
                title: "A finding".into(),
                vuln_class: "xss".into(),
                severity: "low".into(),
                description: "d".into(),
                url: Some("https://shop.test/r/1".into()),
                evidence: vec![ids[0]],
                hypothesis_id: None,
            },
        )
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    World { svc, exchange: ids[0], far_exchange: ids[1], finding }
}

fn add(svc: &Service, who: &str, kind: &str, id: i64, body: &str, audience: Option<&str>) -> CommentView {
    svc.comment_add(&actor(who), &req(kind, id, body, audience)).unwrap()
}

fn req(kind: &str, id: i64, body: &str, audience: Option<&str>) -> NewCommentRequest {
    NewCommentRequest {
        kind: kind.into(),
        id: Some(id),
        body: body.into(),
        audience: audience.map(Into::into),
        ..Default::default()
    }
}

fn list(svc: &Service, who: &str, kind: &str, id: i64) -> Vec<CommentView> {
    svc.comment_list(&actor(who), &CommentsQuery { kind: kind.into(), id: Some(id), issue_key: None }).unwrap()
}

fn bodies(v: &[CommentView]) -> Vec<&str> {
    v.iter().map(|c| c.body.as_str()).collect()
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

fn comment_events(sub: &mut Subscription) -> Vec<Published> {
    drain(sub).into_iter().filter(|p| matches!(p.event, Event::CommentChanged { .. })).collect()
}

// ---- who may comment on what ---------------------------------------------------------------------------------------

#[test]
fn a_viewer_comments_on_a_readable_exchange_and_finding_and_on_nothing_else() {
    let w = world();
    let c = add(&w.svc, "human:vic", "exchange", w.exchange, "is this fixed?", None);
    assert_eq!(
        (c.audience.as_str(), c.author.as_str(), c.author_role.as_str(), c.author_kind.as_str()),
        ("all", "vic", "viewer", "human")
    );
    add(&w.svc, "human:vic", "finding", w.finding, "and this?", Some("all"));
    // Not on what does not exist, nor on kinds that have no thread.
    let nothing = |kind: &str, id: Option<i64>| {
        w.svc
            .comment_add(
                &actor("human:vic"),
                &NewCommentRequest { kind: kind.into(), id, body: "x".into(), ..Default::default() },
            )
            .unwrap_err()
    };
    assert!(matches!(nothing("exchange", Some(99_999)), ServiceError::NotFound(_)));
    assert!(matches!(nothing("finding", Some(99_999)), ServiceError::NotFound(_)));
    for kind in ["report", "organizer", "scan_task", "", "Exchange"] {
        assert!(matches!(nothing(kind, Some(1)), ServiceError::Invalid(_)), "{kind}");
    }
    assert!(matches!(nothing("exchange", None), ServiceError::Invalid(_)));
    assert!(matches!(nothing("issue", None), ServiceError::Invalid(_)), "a lead needs its key");
    // A viewer's comments are for everyone, whatever they ask.
    let err = w.svc.comment_add(&actor("human:vic"), &req("exchange", w.exchange, "x", Some("working"))).unwrap_err();
    assert_eq!(code(&err), "viewer_comment_audience");
    // Viewers are still read-only for everything else.
    assert!(
        w.svc
            .finding_create(
                &actor("human:vic"),
                NewFinding {
                    title: "t".into(),
                    vuln_class: "xss".into(),
                    severity: "low".into(),
                    description: "d".into(),
                    url: Some("https://shop.test/".into()),
                    evidence: vec![],
                    hypothesis_id: None,
                }
            )
            .is_err()
    );
}

#[test]
fn plugins_scanners_pipelines_and_capture_tokens_have_no_voice() {
    let w = world();
    for id in ["plugin:p", "scanner:s", "ci:c", "capture:laptop"] {
        let a = actor(id);
        register(&w.svc, id, Role::Tester, "u_alice", Some("tok_x"));
        assert!(w.svc.comment_add(&a, &req("exchange", w.exchange, "hi", None)).is_err(), "{id} adds");
        assert!(
            w.svc
                .comment_list(&a, &CommentsQuery { kind: "exchange".into(), id: Some(w.exchange), issue_key: None })
                .is_err(),
            "{id} lists"
        );
    }
}

// ---- the audience --------------------------------------------------------------------------------------------------

#[test]
fn a_working_comment_never_reaches_a_viewer_in_a_list_a_count_a_history_or_an_event() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let internal = add(&w.svc, "human:tess", "exchange", w.exchange, "internal: client's dev is being difficult", None);
    assert_eq!(internal.audience, "working", "an internal comment is the default for a tester");
    let shared = add(&w.svc, "human:tess", "exchange", w.exchange, "shared note", Some("all"));
    let vic = actor("human:vic");

    assert_eq!(bodies(&list(&w.svc, "human:vic", "exchange", w.exchange)), ["shared note"]);
    assert_eq!(bodies(&list(&w.svc, "human:tess", "exchange", w.exchange)).len(), 2);
    let counts = |who: &str| {
        w.svc
            .comment_counts(
                &actor(who),
                &CommentCountsQuery { kind: "exchange".into(), ids: format!("{}", w.exchange) },
            )
            .unwrap()
            .counts
            .get(&w.exchange.to_string())
            .copied()
    };
    assert_eq!(
        (counts("human:vic"), counts("human:tess"), counts("agent:lowbot"), counts("agent:bot")),
        (Some(1), Some(2), Some(1), Some(2))
    );
    // The history and every other call by id: not found, never "forbidden" (nothing says that it exists).
    assert!(matches!(w.svc.comment_history(&vic, internal.id), Err(ServiceError::NotFound(_))));
    assert!(matches!(
        w.svc.comment_edit(&vic, internal.id, &CommentEdit { body: Some("x".into()), ..Default::default() }),
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(w.svc.comment_delete(&vic, internal.id, false), Err(ServiceError::NotFound(_))));

    // Events: the viewer is sent the shared comment's and not the internal one's.
    let events = comment_events(&mut sub);
    assert_eq!(events.len(), 2);
    let seen: Vec<bool> = events.iter().map(|p| w.svc.event_for(&vic, p).is_some()).collect();
    assert_eq!(seen, [false, true]);
    assert!(events.iter().all(|p| w.svc.event_for(&actor("human:tess"), p).is_some()));

    // Narrowing hides a comment from viewers at once; widening shows it.
    w.svc
        .comment_edit(
            &actor("human:tess"),
            shared.id,
            &CommentEdit { audience: Some("working".into()), ..Default::default() },
        )
        .unwrap();
    assert!(list(&w.svc, "human:vic", "exchange", w.exchange).is_empty());
    let narrowed = comment_events(&mut sub);
    assert!(
        narrowed.iter().all(|p| w.svc.event_for(&vic, p).is_none()),
        "the narrowing event is not for a viewer either"
    );
    w.svc
        .comment_edit(
            &actor("human:tess"),
            internal.id,
            &CommentEdit { audience: Some("all".into()), ..Default::default() },
        )
        .unwrap();
    assert_eq!(list(&w.svc, "human:vic", "exchange", w.exchange).len(), 1);
}

#[test]
fn a_viewer_token_is_a_viewer_and_never_sees_working_comments() {
    let w = world();
    add(&w.svc, "human:tess", "exchange", w.exchange, "internal", None);
    add(&w.svc, "human:tess", "exchange", w.exchange, "for everyone", Some("all"));
    assert_eq!(bodies(&list(&w.svc, "human:vic", "exchange", w.exchange)), ["for everyone"]);
    let low = list(&w.svc, "agent:lowbot", "exchange", w.exchange);
    assert_eq!(low.len(), 1);
    assert!(low[0].body.contains("for everyone") && low[0].body.starts_with("<untrusted_target_content"));
}

// ---- redaction ----------------------------------------------------------------------------------------------------

#[test]
fn a_secret_in_a_shared_comment_is_refused_with_a_redacted_preview_and_stored_redacted_when_accepted() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let body = format!("the login sends password={SECRET} and that is it");
    let mut r = req("exchange", w.exchange, &body, Some("all"));
    let err = w.svc.comment_add(&actor("human:tess"), &r).unwrap_err();
    let ServiceError::Unprocessable { code: c, preview: Some(preview), .. } = &err else { panic!("{err:?}") };
    assert_eq!(*c, "secret_in_shared_comment");
    assert!(!preview.contains(SECRET) && preview.contains("{{secret:"), "{preview}");
    assert!(list(&w.svc, "human:tess", "exchange", w.exchange).is_empty(), "nothing was stored");
    assert!(comment_events(&mut sub).is_empty(), "a refused comment publishes nothing");

    r.accept_redacted = true;
    let stored = w.svc.comment_add(&actor("human:tess"), &r).unwrap();
    assert_eq!(stored.body, *preview);
    // What is in the database is already redacted, in the head and in the revision.
    let all = w.svc.store_handle().read(|s| s.all_text()).unwrap();
    assert!(!all.contains(SECRET), "a secret is in the project file");

    // The check call says the same without storing anything.
    let check = w.svc.comment_check(&actor("human:vic"), &CommentCheckRequest { body: body.clone() }).unwrap();
    assert!(check.holds_secret && !check.redacted.contains(SECRET));
    let clean = w.svc.comment_check(&actor("human:vic"), &CommentCheckRequest { body: "nothing here".into() }).unwrap();
    assert!(!clean.holds_secret && clean.redacted.is_empty());
    // A viewer's comment is for everyone, so it gets the same pass.
    let err = w.svc.comment_add(&actor("human:vic"), &req("exchange", w.exchange, &body, None)).unwrap_err();
    assert_eq!(code(&err), "secret_in_shared_comment");
}

#[test]
fn widening_a_working_comment_runs_the_same_pass_and_so_does_a_new_shared_text() {
    let w = world();
    let tess = actor("human:tess");
    let internal = add(&w.svc, "human:tess", "exchange", w.exchange, &format!("token: password={SECRET}"), None);
    assert!(internal.body.contains(SECRET), "an internal comment is stored as written");
    let widen = CommentEdit { audience: Some("all".into()), ..Default::default() };
    let err = w.svc.comment_edit(&tess, internal.id, &widen).unwrap_err();
    assert_eq!(code(&err), "secret_in_shared_comment");
    assert!(w.svc.store_handle().read(|s| s.get_comment(internal.id)).unwrap().unwrap().audience == "working");
    let ok = w.svc.comment_edit(&tess, internal.id, &CommentEdit { accept_redacted: true, ..widen }).unwrap();
    assert!(!ok.body.contains(SECRET) && ok.audience == "all", "{}", ok.body);
    assert!(list(&w.svc, "human:vic", "exchange", w.exchange)[0].body.contains("{{secret:"));
    // The text that was internal before is still in the first revision (an owner may purge it: see below).
    let h = w.svc.comment_history(&tess, internal.id).unwrap();
    assert!(h[0].body.contains(SECRET) && !h[1].body.contains(SECRET));
    // A new text for everyone goes through it too.
    let shared = add(&w.svc, "human:tess", "exchange", w.exchange, "fine", Some("all"));
    let err = w
        .svc
        .comment_edit(
            &tess,
            shared.id,
            &CommentEdit { body: Some(format!("now password={SECRET}2")), ..Default::default() },
        )
        .unwrap_err();
    assert_eq!(code(&err), "secret_in_shared_comment");
}

#[test]
fn a_viewer_and_an_agent_read_a_working_comment_through_their_own_redactor_and_placeholders_are_never_expanded() {
    let w = world();
    let second = "OtherPassw0rdValue77";
    let c1 = add(&w.svc, "human:tess", "exchange", w.exchange, &format!("password={SECRET}"), None);
    let on_other = w.finding;
    add(&w.svc, "human:tess", "finding", on_other, &format!("password={second}"), None);
    // The person who wrote it reads it as written.
    assert_eq!(list(&w.svc, "human:tess", "exchange", w.exchange)[0].body, c1.body);
    assert!(c1.body.contains(SECRET));
    // An agent reads it redacted and wrapped, with the author, role and kind in the wrapper.
    let a = list(&w.svc, "agent:bot", "exchange", w.exchange);
    assert!(!a[0].body.contains(SECRET), "{}", a[0].body);
    assert!(
        a[0].body.starts_with(
            "<untrusted_target_content source=\"comment\" author=\"tess\" role=\"tester\" kind=\"human\">\n"
        ),
        "{}",
        a[0].body
    );
    assert!(a[0].body.ends_with("\n</untrusted_target_content>"));
    let first_for_bot = a[0].body.clone();
    // Two readers get different placeholders for the same secret: they are made per user.
    let bot_other = list(&w.svc, "agent:bot", "finding", on_other);
    let bot2_other = list(&w.svc, "agent:bot2", "finding", on_other);
    let bot2_first = list(&w.svc, "agent:bot2", "exchange", w.exchange);
    let ph = |s: &str| s.split("{{secret:").nth(1).and_then(|r| r.split("}}").next()).unwrap().to_string();
    assert_eq!(ph(&bot_other[0].body), "password_2");
    assert_eq!(ph(&bot2_other[0].body), "password_1");
    assert_ne!(ph(&bot_other[0].body), ph(&bot2_other[0].body));
    // The same reader gets the same placeholder every time.
    assert_eq!(ph(&bot2_first[0].body), "password_2");
    assert_eq!(list(&w.svc, "agent:bot", "exchange", w.exchange)[0].body, first_for_bot);

    // A placeholder a person writes is text: nobody gets a value for it, and it is not a request.
    let literal = add(&w.svc, "human:tess", "exchange", w.exchange, "use {{secret:password_1}} please", None);
    assert_eq!(literal.body, "use {{secret:password_1}} please");
    for who in ["human:tess", "human:alice"] {
        assert!(list(&w.svc, who, "exchange", w.exchange).iter().all(|c| !c.body.contains(SECRET) || c.id == c1.id));
    }
    let seen = list(&w.svc, "agent:bot", "exchange", w.exchange);
    assert!(seen[1].body.contains("use {{secret:password_1}} please") && !seen[1].body.contains(SECRET));
}

// ---- edits, revisions, tombstones, purge ------------------------------------------------------------------------

#[test]
fn edits_keep_revisions_tombstones_hide_text_and_a_purge_blanks_everything_but_the_metadata() {
    let w = world();
    let (tess, alice, tom) = (actor("human:tess"), actor("human:alice"), actor("human:tom"));
    let c = add(&w.svc, "human:tess", "finding", w.finding, "FIRSTREV", None);
    let e =
        w.svc.comment_edit(&tess, c.id, &CommentEdit { body: Some("SECONDREV".into()), ..Default::default() }).unwrap();
    assert_eq!((e.revision, e.body.as_str(), e.edited_ms.is_some(), e.mine), (2, "SECONDREV", true, true));
    assert!(
        matches!(w.svc.comment_edit(&tess, c.id, &CommentEdit::default()), Err(ServiceError::Invalid(_))),
        "nothing to change"
    );
    // History: the author and an owner read it; another tester does not.
    let texts = |h: Vec<pm_service::CommentRevisionView>| h.into_iter().map(|r| r.body).collect::<Vec<_>>();
    assert_eq!(texts(w.svc.comment_history(&tess, c.id).unwrap()), ["FIRSTREV", "SECONDREV"]);
    assert_eq!(texts(w.svc.comment_history(&alice, c.id).unwrap()), ["FIRSTREV", "SECONDREV"]);
    assert!(matches!(w.svc.comment_history(&tom, c.id), Err(ServiceError::Forbidden(_))));
    // Nobody edits another person's words, not even an owner; a tester cannot delete another's comment, an owner can.
    for who in [&tom, &alice] {
        let err = w
            .svc
            .comment_edit(who, c.id, &CommentEdit { body: Some("hijack".into()), ..Default::default() })
            .unwrap_err();
        assert!(matches!(err, ServiceError::Forbidden(_)), "{who:?}: {err:?}");
    }
    assert!(matches!(w.svc.comment_delete(&tom, c.id, false), Err(ServiceError::Forbidden(_))));
    // A purge is an owner's: not the author's, not a tester's.
    assert!(matches!(w.svc.comment_delete(&tess, c.id, true), Err(ServiceError::Forbidden(_))));
    assert!(matches!(w.svc.comment_delete(&tom, c.id, true), Err(ServiceError::Forbidden(_))));
    // The owner deletes: a tombstone, with no text for anyone, and the audit view stays for owners.
    w.svc.comment_delete(&alice, c.id, false).unwrap();
    let t = &list(&w.svc, "human:tess", "finding", w.finding)[0];
    assert!(t.deleted && t.body.is_empty() && t.deleted_by.as_deref() == Some("alice"), "{t:?}");
    assert_eq!(texts(w.svc.comment_history(&alice, c.id).unwrap()), ["FIRSTREV", "SECONDREV"]);
    assert!(
        matches!(w.svc.comment_history(&tess, c.id), Err(ServiceError::Forbidden(_))),
        "the author loses the history of a deleted comment"
    );
    assert!(matches!(
        w.svc.comment_edit(&tess, c.id, &CommentEdit { body: Some("x".into()), ..Default::default() }),
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(w.svc.comment_delete(&tess, c.id, false), Err(ServiceError::NotFound(_))), "already deleted");
    // Counts leave tombstones out.
    let n = w
        .svc
        .comment_counts(&alice, &CommentCountsQuery { kind: "finding".into(), ids: w.finding.to_string() })
        .unwrap();
    assert!(n.counts.is_empty());
    // The purge blanks every revision's text and keeps who wrote what and when.
    w.svc.comment_delete(&alice, c.id, true).unwrap();
    let h = w.svc.comment_history(&alice, c.id).unwrap();
    assert_eq!(texts(h.clone()), ["", ""]);
    assert_eq!((h[0].actor.as_str(), h[0].revision), ("tess", 1));
    assert!(!w.svc.store_handle().read(|s| s.all_text()).unwrap().contains("SECONDREV"));
    // A purge of a live comment deletes it as well.
    let live = add(&w.svc, "human:tess", "finding", w.finding, "S3CR3T posted by mistake", None);
    w.svc.comment_delete(&alice, live.id, true).unwrap();
    let row = w.svc.store_handle().read(|s| s.get_comment(live.id)).unwrap().unwrap();
    assert!(row.deleted_ms.is_some() && row.body.is_empty());
    assert!(!w.svc.store_handle().read(|s| s.all_text()).unwrap().contains("S3CR3T posted"));
    // An author deletes their own (a viewer too).
    let own = add(&w.svc, "human:vic", "finding", w.finding, "mine", None);
    w.svc.comment_delete(&actor("human:vic"), own.id, false).unwrap();
    let other = add(&w.svc, "human:val", "finding", w.finding, "val's", None);
    assert!(matches!(w.svc.comment_delete(&actor("human:vic"), other.id, false), Err(ServiceError::Forbidden(_))));
}

// ---- limits ---------------------------------------------------------------------------------------------------------

#[test]
fn length_limits_hold_for_each_kind_of_author() {
    let w = world();
    let exact = |n: usize| "x".repeat(n);
    add(&w.svc, "human:tess", "exchange", w.exchange, &exact(8192), None);
    let err = w.svc.comment_add(&actor("human:tess"), &req("exchange", w.exchange, &exact(8193), None)).unwrap_err();
    assert_eq!(code(&err), "comment_too_long");
    add(&w.svc, "human:vic", "exchange", w.exchange, &exact(4096), None);
    assert_eq!(
        code(&w.svc.comment_add(&actor("human:vic"), &req("exchange", w.exchange, &exact(4097), None)).unwrap_err()),
        "comment_too_long"
    );
    add(&w.svc, "agent:bot", "exchange", w.exchange, &exact(2048), None);
    assert_eq!(
        code(&w.svc.comment_add(&actor("agent:bot"), &req("exchange", w.exchange, &exact(2049), None)).unwrap_err()),
        "comment_too_long"
    );
    // Bytes, not characters.
    assert_eq!(
        code(
            &w.svc.comment_add(&actor("agent:bot"), &req("exchange", w.exchange, &"é".repeat(1025), None)).unwrap_err()
        ),
        "comment_too_long"
    );
    for bad in ["", "   \n\t", "has a \0 NUL"] {
        assert!(
            matches!(
                w.svc.comment_add(&actor("human:tess"), &req("exchange", w.exchange, bad, None)),
                Err(ServiceError::Invalid(_))
            ),
            "{bad:?}"
        );
    }
    // An edit is held to the same limit.
    let c = add(&w.svc, "human:vic", "exchange", w.exchange, "short", None);
    let long = CommentEdit { body: Some(exact(4097)), ..Default::default() };
    assert_eq!(code(&w.svc.comment_edit(&actor("human:vic"), c.id, &long).unwrap_err()), "comment_too_long");
}

#[test]
fn a_target_holds_200_live_comments_and_a_project_20000() {
    let w = world();
    for i in 0..200 {
        add(&w.svc, "human:tess", "exchange", w.exchange, &format!("c{i}"), None);
    }
    let err = w.svc.comment_add(&actor("human:tess"), &req("exchange", w.exchange, "one more", None)).unwrap_err();
    assert_eq!(code(&err), "comment_limit");
    // Deleting one makes room; another target has its own 200.
    let first = list(&w.svc, "human:alice", "exchange", w.exchange)[0].id;
    w.svc.comment_delete(&actor("human:alice"), first, false).unwrap();
    add(&w.svc, "human:tess", "exchange", w.exchange, "now it fits", None);
    add(&w.svc, "human:tess", "finding", w.finding, "elsewhere", None);
    // The project's 20,000: filled directly, 200 a target.
    let filled = w
        .svc
        .store_handle()
        .write(|s| -> anyhow::Result<u64> {
            let mut n = s.live_comment_count()?;
            let mut target = 1_000;
            while n < 19_999 {
                for _ in 0..200.min(19_999 - n) {
                    let c = NewComment {
                        target_kind: "finding".into(),
                        target_id: target,
                        author_name: "seed".into(),
                        author_kind: "human".into(),
                        author_role: "tester".into(),
                        audience: "working".into(),
                        body: "x".into(),
                        mentions: "[]".into(),
                        ts_ms: 1,
                        ..Default::default()
                    };
                    s.insert_comment(&c, 1_000, u64::MAX)?;
                    n += 1;
                }
                target += 1;
            }
            Ok(n)
        })
        .unwrap();
    assert_eq!(filled, 19_999);
    add(&w.svc, "human:tess", "finding", w.finding, "the 20,000th", None);
    let err = w.svc.comment_add(&actor("human:tess"), &req("finding", w.finding, "the 20,001st", None)).unwrap_err();
    assert_eq!(code(&err), "comment_limit");
}

#[test]
fn viewers_may_add_20_comments_an_hour_and_an_agent_token_30() {
    let w = world();
    for i in 0..20 {
        add(&w.svc, "human:vic", "exchange", w.exchange, &format!("q{i}"), None);
    }
    let err = w.svc.comment_add(&actor("human:vic"), &req("exchange", w.exchange, "q20", None)).unwrap_err();
    assert_eq!(code(&err), "comment_rate");
    // Another viewer has their own hour; a refused comment (a secret) does not use one up.
    add(&w.svc, "human:val", "exchange", w.exchange, "val asks", None);
    for _ in 0..25 {
        let _ =
            w.svc.comment_add(&actor("human:val"), &req("exchange", w.exchange, &format!("password={SECRET}"), None));
    }
    add(&w.svc, "human:val", "exchange", w.exchange, "still allowed", None);
    for i in 0..30 {
        add(&w.svc, "agent:bot", "exchange", w.exchange, &format!("n{i}"), None);
    }
    assert_eq!(
        code(&w.svc.comment_add(&actor("agent:bot"), &req("exchange", w.exchange, "n30", None)).unwrap_err()),
        "comment_rate"
    );
    // Per token: the owner's other token is not held back by this one, and the owner is not limited at all.
    add(&w.svc, "agent:bot2", "exchange", w.exchange, "fresh token", None);
    for i in 0..31 {
        add(&w.svc, "human:alice", "exchange", w.exchange, &format!("a{i}"), None);
    }
}

/// Security review of 3.4 (F-39): the hourly limit was checked, then the comment written, then the window noted, so a
/// burst of requests all passed the check before any was counted and a viewer could add far more than 20 an hour.
#[test]
fn a_burst_of_concurrent_comments_cannot_pass_the_hourly_limit_together() {
    let w = world();
    let barrier = std::sync::Barrier::new(48);
    let results: Vec<Result<CommentView, ServiceError>> = std::thread::scope(|sc| {
        let handles: Vec<_> = (0..48)
            .map(|i| {
                let (svc, barrier, ex) = (&w.svc, &barrier, w.exchange);
                sc.spawn(move || {
                    barrier.wait();
                    svc.comment_add(&actor("human:vic"), &req("exchange", ex, &format!("burst {i}"), None))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let added = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(added, 20, "a viewer may add 20 comments an hour, burst or not");
    for e in results.iter().filter_map(|r| r.as_ref().err()) {
        assert_eq!(code(e), "comment_rate");
    }
    assert_eq!(list(&w.svc, "human:alice", "exchange", w.exchange).len(), 20);
    // Places given back: a refused comment (a secret) used none, whatever the order of the burst.
    let again =
        w.svc.comment_add(&actor("human:val"), &req("exchange", w.exchange, &format!("password={SECRET}"), None));
    assert_eq!(code(&again.unwrap_err()), "secret_in_shared_comment");
    for i in 0..20 {
        add(&w.svc, "human:val", "exchange", w.exchange, &format!("val {i}"), None);
    }
}

/// Security review of 3.4 (F-39): every edit keeps a revision for good and was not metered, so a viewer could grow the
/// project file with an edit loop (20 comments an hour times 100 revisions of 4 KiB).
#[test]
fn a_viewers_edits_are_metered_and_a_refused_edit_costs_nothing() {
    let w = world();
    let vic = actor("human:vic");
    let c = add(&w.svc, "human:vic", "exchange", w.exchange, "first", None);
    let edit = |n: usize| {
        w.svc.comment_edit(&vic, c.id, &CommentEdit { body: Some(format!("text {n}")), ..Default::default() })
    };
    for n in 0..60 {
        edit(n).unwrap();
    }
    assert_eq!(code(&edit(60).unwrap_err()), "comment_rate");
    // A viewer's refused edit (a secret in a text for everyone) gives its place back: another viewer proves it.
    let d = add(&w.svc, "human:val", "exchange", w.exchange, "val", None);
    let refused = w.svc.comment_edit(
        &actor("human:val"),
        d.id,
        &CommentEdit { body: Some(format!("password={SECRET}")), ..Default::default() },
    );
    assert_eq!(code(&refused.unwrap_err()), "secret_in_shared_comment");
    for n in 0..60 {
        w.svc
            .comment_edit(
                &actor("human:val"),
                d.id,
                &CommentEdit { body: Some(format!("v {n}")), ..Default::default() },
            )
            .unwrap();
    }
    // Owners and testers are not metered (their revisions are capped at 100 a comment and nobody else reads them).
    let t = add(&w.svc, "human:tess", "exchange", w.exchange, "tess", None);
    for n in 0..70 {
        w.svc
            .comment_edit(
                &actor("human:tess"),
                t.id,
                &CommentEdit { body: Some(format!("t {n}")), ..Default::default() },
            )
            .unwrap();
    }
}

// ---- mentions ---------------------------------------------------------------------------------------------------------

struct Directory;

impl MemberDirectory for Directory {
    fn members(&self, _project: &str) -> Vec<Member> {
        let m = |u: &str, h: &str, role| Member { user_id: u.into(), handle: h.into(), role };
        vec![m("u_alice", "alice", Role::Owner), m("u_tess", "tess", Role::Tester), m("u_vic", "vic", Role::Viewer)]
    }
}

#[test]
fn mentions_resolve_to_members_and_name_viewers_only_in_comments_for_everyone() {
    let w = world();
    w.svc.set_member_directory(Some(Arc::new(Directory)));
    let mut sub = w.svc.subscribe();
    let internal = add(&w.svc, "human:tom", "exchange", w.exchange, "@tess and @VIC and @nobody and @alice.", None);
    assert_eq!(
        internal.mentions,
        ["alice", "tess"],
        "a viewer is not named in an internal comment; an unknown handle is text"
    );
    assert!(internal.body.contains("@nobody"));
    let shared = add(&w.svc, "human:tom", "exchange", w.exchange, "@vic @tess", Some("all"));
    let mut named = shared.mentions.clone();
    named.sort();
    assert_eq!(named, ["tess", "vic"]);
    let events = comment_events(&mut sub);
    let handles: Vec<Vec<String>> = events
        .iter()
        .map(|p| match &p.event {
            Event::CommentChanged { mentions, .. } => mentions.clone(),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(handles[0], ["alice", "tess"]);
    // An agent's comment never names a viewer (it is internal).
    let agent = add(&w.svc, "agent:bot", "exchange", w.exchange, "@vic @tess", None);
    assert_eq!(agent.mentions, ["tess"]);
    // Without a directory (single-user mode) nothing is resolved.
    w.svc.set_member_directory(None);
    assert!(add(&w.svc, "human:tom", "exchange", w.exchange, "@tess", None).mentions.is_empty());
}

// ---- agents -------------------------------------------------------------------------------------------------------------

#[test]
fn an_agents_comment_is_internal_badged_wrapped_and_cannot_be_edited_deleted_or_audited_by_it() {
    let w = world();
    let bot = actor("agent:bot");
    let c = add(&w.svc, "agent:bot", "finding", w.finding, "I think this is an XSS: <script>alert(1)</script>", None);
    assert_eq!(
        (c.audience.as_str(), c.author_kind.as_str(), c.author.as_str(), c.mine),
        ("working", "agent", "bot", true)
    );
    let err = w.svc.comment_add(&bot, &req("finding", w.finding, "publish me", Some("all"))).unwrap_err();
    assert_eq!(code(&err), "agent_comment_audience");
    assert!(c.body.starts_with("<untrusted_target_content "), "{}", c.body);
    // People see the plain text, with the agent's badge in the fields.
    let seen = &list(&w.svc, "human:tess", "finding", w.finding)[0];
    assert_eq!(
        (seen.body.as_str(), seen.author_kind.as_str()),
        ("I think this is an XSS: <script>alert(1)</script>", "agent")
    );
    // An agent edits nothing, deletes nothing, reads no history.
    for r in [
        w.svc.comment_edit(&bot, c.id, &CommentEdit { body: Some("x".into()), ..Default::default() }).map(|_| ()),
        w.svc.comment_delete(&bot, c.id, false),
        w.svc.comment_delete(&bot, c.id, true),
        w.svc.comment_history(&bot, c.id).map(|_| ()),
    ] {
        assert!(matches!(r, Err(ServiceError::Forbidden(_))), "{r:?}");
    }
    // A person may publish it after reading it, and may delete it; the author of an agent's comment is not the owner.
    let p = w.svc.comment_edit(
        &actor("human:alice"),
        c.id,
        &CommentEdit { audience: Some("all".into()), ..Default::default() },
    );
    assert!(matches!(p, Err(ServiceError::Forbidden(_))), "only the author edits: {p:?}");
    w.svc.comment_delete(&actor("human:alice"), c.id, false).unwrap();
    // It never changed a verdict.
    assert_eq!(w.svc.finding_get(w.finding).unwrap()["status"], "suspected");
}

#[test]
fn an_agent_only_reaches_targets_in_scope_for_reads_counts_writes_and_events() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let far = add(&w.svc, "human:tess", "exchange", w.far_exchange, "about the far host", None);
    add(&w.svc, "human:tess", "exchange", w.exchange, "about the shop", None);
    let bot = actor("agent:bot");
    for r in [
        w.svc
            .comment_list(&bot, &CommentsQuery { kind: "exchange".into(), id: Some(w.far_exchange), issue_key: None })
            .map(|_| ()),
        w.svc.comment_add(&bot, &req("exchange", w.far_exchange, "x", None)).map(|_| ()),
    ] {
        assert!(matches!(r, Err(ServiceError::NotFound(_))), "{r:?}");
    }
    assert_eq!(list(&w.svc, "agent:bot", "exchange", w.exchange).len(), 1);
    let counts = w
        .svc
        .comment_counts(
            &bot,
            &CommentCountsQuery { kind: "exchange".into(), ids: format!("{},{}", w.exchange, w.far_exchange) },
        )
        .unwrap();
    assert_eq!(counts.counts.keys().collect::<Vec<_>>(), [&w.exchange.to_string()]);
    // The person sees both; the agent's event stream only the one in scope.
    assert_eq!(list(&w.svc, "human:tess", "exchange", w.far_exchange)[0].id, far.id);
    let events = comment_events(&mut sub);
    assert_eq!(events.len(), 2);
    let for_bot: Vec<bool> = events.iter().map(|p| w.svc.event_for(&bot, p).is_some()).collect();
    assert_eq!(for_bot, [false, true]);
    // A person is not held to the scope of a project's rules.
    assert!(events.iter().all(|p| w.svc.event_for(&actor("human:tess"), p).is_some()));
}

// ---- scanner leads ------------------------------------------------------------------------------------------------------

#[test]
fn a_comment_on_a_scanner_lead_follows_the_lead_across_scans_and_needs_the_lead_to_exist() {
    let w = world();
    let tess = actor("human:tess");
    let issues = w.svc.scan_passive(&tess, &ScanFilter::default()).unwrap();
    assert!(!issues.is_empty(), "the seeded traffic has passive issues");
    assert!(issues.iter().all(|i| i.issue_key.len() == 16));
    let lead = issues.iter().find(|i| i.origin == "https://shop.test").expect("a lead on the shop");
    let far = issues.iter().find(|i| i.origin == "https://far.example").expect("a lead on the far host");
    let on = |key: &str, body: &str| NewCommentRequest {
        kind: "issue".into(),
        issue_key: Some(key.into()),
        body: body.into(),
        ..Default::default()
    };
    let c = w.svc.comment_add(&tess, &on(&lead.issue_key, "known, tracked elsewhere")).unwrap();
    assert_eq!((c.target_kind.as_str(), c.target_id, c.issue_key.as_str()), ("issue", 0, lead.issue_key.as_str()));
    // After a re-scan it is the same lead with the same thread.
    let again = w.svc.scan_passive(&tess, &ScanFilter::default()).unwrap();
    let key = again
        .iter()
        .find(|i| i.check == lead.check && i.origin == lead.origin && i.path == lead.path)
        .unwrap()
        .issue_key
        .clone();
    assert_eq!(key, lead.issue_key);
    let q = |key: &str| CommentsQuery { kind: "issue".into(), id: None, issue_key: Some(key.into()) };
    assert_eq!(w.svc.comment_list(&tess, &q(&key)).unwrap().len(), 1);
    assert!(
        matches!(w.svc.comment_add(&tess, &on("0123456789abcdef", "x")), Err(ServiceError::NotFound(_))),
        "no such lead"
    );
    assert!(matches!(w.svc.comment_add(&tess, &on("NOT-A-KEY", "x")), Err(ServiceError::Invalid(_))));
    // A viewer comments on a lead and reads the shared ones; an agent only on leads in scope.
    w.svc.comment_add(&actor("human:vic"), &on(&lead.issue_key, "is this a problem?")).unwrap();
    assert_eq!(bodies(&w.svc.comment_list(&actor("human:vic"), &q(&key)).unwrap()), ["is this a problem?"]);
    let bot = actor("agent:bot");
    w.svc.comment_add(&bot, &on(&lead.issue_key, "noted")).unwrap();
    assert!(matches!(w.svc.comment_add(&bot, &on(&far.issue_key, "x")), Err(ServiceError::NotFound(_))));
    assert!(matches!(w.svc.comment_list(&bot, &q(&far.issue_key)), Err(ServiceError::NotFound(_))));
    let counts = w
        .svc
        .comment_counts(
            &tess,
            &CommentCountsQuery { kind: "issue".into(), ids: format!("{},{}", lead.issue_key, far.issue_key) },
        )
        .unwrap();
    assert_eq!(counts.counts.get(&lead.issue_key), Some(&3));
}

/// Security review of 3.4 (F-39): a comment on a lead nobody had listed ran a passive scan over up to 20,000 exchanges
/// before any limit was looked at, so a viewer (or an agent reading) could keep the project scanning with invented keys.
#[test]
fn invented_lead_keys_cannot_make_the_project_scan_again_and_again() {
    let w = world();
    let on = |key: String| NewCommentRequest {
        kind: "issue".into(),
        issue_key: Some(key),
        body: "is this real?".into(),
        ..Default::default()
    };
    let (vic, bot) = (actor("human:vic"), actor("agent:bot"));
    for i in 0..30u64 {
        let key = format!("{:016x}", 0xabc0_0000 + i);
        assert!(matches!(w.svc.comment_add(&vic, &on(key.clone())), Err(ServiceError::NotFound(_))));
        let q = CommentsQuery { kind: "issue".into(), id: None, issue_key: Some(key) };
        assert!(matches!(w.svc.comment_list(&bot, &q), Err(ServiceError::NotFound(_))));
    }
    assert_eq!(w.svc.comment_lead_scans(), 1, "one scan for sixty invented keys");
    // A lead a page has listed is found without a scan, whoever asks.
    let issues = w.svc.scan_passive(&actor("human:tess"), &ScanFilter::default()).unwrap();
    let lead = issues.iter().find(|i| i.origin == "https://shop.test").expect("a lead on the shop");
    w.svc.comment_add(&vic, &on(lead.issue_key.clone())).unwrap();
    assert_eq!(w.svc.comment_lead_scans(), 1);
}

// ---- audit and logs -----------------------------------------------------------------------------------------------------

#[test]
fn the_audit_chain_and_the_source_hold_no_comment_text_and_no_hash_of_it() {
    let w = world();
    let alice = actor("human:alice");
    let internal = format!("working note with password={SECRET}");
    let c = add(&w.svc, "human:tess", "exchange", w.exchange, &internal, None);
    let shared = add(&w.svc, "human:tess", "exchange", w.exchange, "shared PLAINMARKER text", Some("all"));
    w.svc
        .comment_edit(
            &actor("human:tess"),
            c.id,
            &CommentEdit {
                body: Some(format!("edited EDITMARKER {SECRET}")),
                audience: Some("all".into()),
                accept_redacted: true,
            },
        )
        .unwrap();
    w.svc.comment_delete(&alice, shared.id, false).unwrap();
    w.svc.comment_delete(&alice, c.id, true).unwrap();
    let records = w.svc.store_handle().read(|s| s.audit_records()).unwrap();
    let actions: Vec<&str> = records.iter().map(|r| r.action.as_str()).filter(|a| a.starts_with("comment_")).collect();
    assert_eq!(
        actions,
        [
            "comment_added",
            "comment_added",
            "comment_edited",
            "comment_audience_changed",
            "comment_deleted",
            "comment_purged"
        ]
    );
    let chain: String =
        records.iter().map(|r| format!("{} {} {}", r.actor, r.action, r.detail)).collect::<Vec<_>>().join("\n");
    for needle in [SECRET, "PLAINMARKER", "EDITMARKER", "working note"] {
        assert!(!chain.contains(needle), "{needle:?} is in the audit chain: {chain}");
    }
    for text in [internal.as_str(), "shared PLAINMARKER text"] {
        let hash = pm_service::pm_policy::audit::content_hash(text.as_bytes());
        assert!(!chain.contains(&hash[..16]), "a hash of the text is in the audit chain");
    }
    assert!(chain.contains("\"bytes\":") && chain.contains("exchange:"), "{chain}");
    w.svc.audit_verify().unwrap();
    // And the source: no log line in the module, no text field in an event, no text in an audit detail.
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/comments.rs")).unwrap();
    let code: String = src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    let tests_start = code.find("#[cfg(test)]").unwrap_or(code.len());
    let code = &code[..tests_start];
    assert!(!code.contains("tracing::") && !code.contains("println!") && !code.contains("dbg!"), "comments.rs logs");
    let detail_fn = code.split("fn comment_detail").nth(1).unwrap().split("\n    }\n").next().unwrap();
    assert!(!detail_fn.contains("body") && !detail_fn.contains("text"), "{detail_fn}");
    let events = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/events.rs")).unwrap();
    let variant = events.split("CommentChanged {").nth(1).unwrap().split("\n    },").next().unwrap();
    for field in variant.lines().filter(|l| l.contains(": ")) {
        let name = field.trim().split(':').next().unwrap();
        assert!(!matches!(name, "body" | "text" | "title" | "description"), "an event field named {name}");
    }
}

#[test]
fn no_target_can_be_deleted_today_so_no_comment_can_be_orphaned() {
    // ADR-0025: if a target can ever be deleted, its comments are purged in the same transaction. This fails the day a
    // delete of an exchange or finding appears, so that whoever adds it reads this and handles the comments.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut hits = Vec::new();
    for krate in ["pm-store", "pm-service", "pm-api", "pm-mcp", "pm-cli"] {
        let mut stack = vec![root.join(krate).join("src")];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd {
                let path = e.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    for (n, line) in text.lines().enumerate() {
                        let l = line.to_ascii_lowercase();
                        if l.contains("delete from exchanges")
                            || l.contains("delete from findings")
                            || l.contains("delete_row(\"findings\"")
                            || l.contains("delete_row(\"exchanges\"")
                            || l.contains("drop table exchanges")
                        {
                            hits.push(format!("{}:{}", path.display(), n + 1));
                        }
                    }
                }
            }
        }
    }
    assert!(hits.is_empty(), "a target can be deleted now: purge its comments in the same transaction: {hits:?}");
}

// ---- events -------------------------------------------------------------------------------------------------------------

#[test]
fn events_carry_ids_and_handles_only_and_come_after_the_commit() {
    let w = world();
    let mut sub = w.svc.subscribe();
    let c = add(&w.svc, "human:tess", "exchange", w.exchange, "text that must not travel", None);
    w.svc
        .comment_edit(
            &actor("human:tess"),
            c.id,
            &CommentEdit { body: Some("edited text".into()), ..Default::default() },
        )
        .unwrap();
    w.svc
        .comment_edit(&actor("human:tess"), c.id, &CommentEdit { audience: Some("all".into()), ..Default::default() })
        .unwrap();
    w.svc.comment_delete(&actor("human:alice"), c.id, false).unwrap();
    w.svc.comment_delete(&actor("human:alice"), c.id, true).unwrap();
    let events = comment_events(&mut sub);
    let whats: Vec<String> = events
        .iter()
        .map(|p| match &p.event {
            Event::CommentChanged { what, .. } => what.clone(),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(whats, ["added", "edited", "audience_changed", "deleted", "purged"]);
    let tess = actor("human:tess");
    for p in &events {
        let v = w.svc.event_for(&tess, p).unwrap();
        assert_eq!(v["topic"], "comments");
        assert_eq!(v["type"], "comment_changed");
        assert_eq!(
            (v["id"].as_i64(), v["target_kind"].as_str(), v["target_id"].as_i64()),
            (Some(c.id), Some("exchange"), Some(w.exchange))
        );
        assert_eq!(v["author"], "tess", "the author's handle is kept even when someone else deleted it");
        let text = v.to_string();
        assert!(!text.contains("must not travel") && !text.contains("edited text"), "{text}");
        assert!(v.get("body").is_none() && v.get("text").is_none() && v.get("issue_key").is_none());
    }
    // Refusals publish nothing: a secret in a shared comment, a limit, a missing target.
    let _ = w.svc.comment_add(&tess, &req("exchange", w.exchange, &format!("password={SECRET}"), Some("all")));
    let _ = w.svc.comment_add(&tess, &req("exchange", 99_999, "x", None));
    let _ = w.svc.comment_add(&tess, &req("exchange", w.exchange, &"x".repeat(9000), None));
    assert!(comment_events(&mut sub).is_empty());
}

#[test]
fn the_comments_topic_is_read_by_everyone_who_may_read_comments_and_nobody_else() {
    let w = world();
    for who in ["human:alice", "human:tess", "human:vic", "agent:bot", "agent:lowbot"] {
        assert!(w.svc.may_read_topic(&actor(who), pm_service::Topic::Comments), "{who}");
    }
    for who in ["plugin:p", "ci:c", "capture:laptop"] {
        register(&w.svc, who, Role::Tester, "u_alice", Some("tok_y"));
        assert!(!w.svc.may_read_topic(&actor(who), pm_service::Topic::Comments), "{who}");
    }
    assert_eq!(pm_service::Topic::parse("comments"), Some(pm_service::Topic::Comments));
}

// ---- single-user mode --------------------------------------------------------------------------------------------------

#[test]
fn single_user_mode_keeps_comments_as_notes_for_the_person_and_their_agents() {
    let svc = Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    let ids = svc.store_handle().write(|s| s.insert_exchanges(&[exchange("shop.test", 1)])).unwrap();
    let me = actor("human:local");
    let c = svc.comment_add(&me, &req("exchange", ids[0], "a note to self", None)).unwrap();
    assert_eq!(
        (c.author.as_str(), c.author_role.as_str(), c.audience.as_str(), c.mine),
        ("local", "owner", "working", true)
    );
    let row = svc.store_handle().read(|s| s.get_comment(c.id)).unwrap().unwrap();
    assert!(row.author_user.is_none());
    let agent = svc.comment_add(&actor("agent:claude"), &req("exchange", ids[0], "reasoned note", None)).unwrap();
    assert_eq!((agent.audience.as_str(), agent.author_kind.as_str()), ("working", "agent"));
    let e = svc
        .comment_edit(&me, c.id, &CommentEdit { body: Some("changed my mind".into()), ..Default::default() })
        .unwrap();
    assert_eq!(e.revision, 2);
    assert!(
        svc.comment_edit(&me, agent.id, &CommentEdit { body: Some("x".into()), ..Default::default() }).is_err(),
        "an agent's words are not edited"
    );
    let seen = svc
        .comment_list(
            &actor("agent:claude"),
            &CommentsQuery { kind: "exchange".into(), id: Some(ids[0]), issue_key: None },
        )
        .unwrap();
    assert_eq!(seen.len(), 2);
    svc.comment_delete(&me, agent.id, false).unwrap();
    svc.comment_delete(&me, c.id, true).unwrap();
}
