//! Per-person preferences (ADR-0025 step 3): presence sharing is on until the person turns it off, and each change is
//! one record in the security log.

use super::*;

fn rows(e: &Env) -> i64 {
    e.acc.conn().query_row("SELECT COUNT(*) FROM user_prefs", [], |r| r.get(0)).unwrap()
}

#[test]
fn presence_sharing_is_on_until_the_person_turns_it_off_and_each_change_is_recorded() {
    let e = env();
    let user = bootstrap(&e);
    assert!(e.acc.presence_share(&user.id).unwrap(), "on by default, and reading makes no row");
    assert_eq!(rows(&e), 0);
    assert!(!e.acc.set_presence_share(&user.id, true).unwrap(), "already on: nothing changed");
    assert_eq!(rows(&e), 0);
    assert!(e.acc.set_presence_share(&user.id, false).unwrap());
    assert!(!e.acc.presence_share(&user.id).unwrap());
    assert!(!e.acc.set_presence_share(&user.id, false).unwrap(), "a repeat is not a change");
    assert!(e.acc.set_presence_share(&user.id, true).unwrap());
    assert!(e.acc.presence_share(&user.id).unwrap());
    // Newest first: on, then off.
    let log: Vec<(String, String)> = e
        .acc
        .security_log(50)
        .unwrap()
        .into_iter()
        .filter(|r| r.kind == "presence_pref_set")
        .map(|r| (r.detail, r.actor))
        .collect();
    assert_eq!(log.len(), 2, "two changes, two records: {log:?}");
    assert_eq!(log[0].0, "presence_share=on");
    assert_eq!(log[1].0, "presence_share=off");
    assert!(log.iter().all(|k| k.1 == format!("user:{}", user.id)));
    assert!(matches!(e.acc.set_presence_share("u_nobody", false), Err(AccountError::NoSuchUser)));
    assert!(e.acc.presence_share("u_nobody").unwrap(), "an unknown account reads as the default");
}
