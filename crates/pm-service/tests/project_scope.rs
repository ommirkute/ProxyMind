//! ADR-0023: the second line against a wrong `Service`. A principal that was authorized for one project is refused by
//! the `Service` of another, whatever its role, and a record made for it never enters another project's audit chain.

use pm_service::access::{Perm, Principal, Role};
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::Store;
use pm_service::{Service, ServiceError};
use serde_json::json;

fn service() -> Service {
    let s = Service::new(
        Store::open_in_memory().unwrap(),
        Policy::new(Roe::parse("version: 1\nscope:\n  include: [\"https://app.example.com/\"]\n").unwrap()),
    )
    .unwrap();
    s.set_access_control(true);
    s
}

fn owner(project: Option<&str>) -> Principal {
    let p = Principal::new(Actor::parse("human:alice").unwrap(), Role::Owner);
    match project {
        Some(id) => p.with_project(id),
        None => p,
    }
}

#[test]
fn a_principal_of_another_project_is_refused_whatever_its_role() {
    let a = service();
    let b = service();
    let (id_a, id_b) = (a.project_id().unwrap(), b.project_id().unwrap());
    assert_ne!(id_a, id_b, "two projects, two ids");
    // At home: the role decides, as before.
    a.require(&owner(Some(&id_a)), Perm::RoeWrite).unwrap();
    // The same owner, authorized for A, at B's service: refused, with a 403-class error, before the role is looked at.
    let err = b.require(&owner(Some(&id_a)), Perm::RoeRead).unwrap_err();
    assert!(matches!(err, ServiceError::Forbidden(ref m) if m.contains("different project")), "{err:?}");
    // Not bound to a project (single-user mode, the CLI, background work): unchanged.
    b.require(&owner(None), Perm::RoeWrite).unwrap();
    // The registry carries the project: an actor registered for A is refused by B's `require_actor` once B has it too.
    b.register_principal(&owner(Some(&id_a)));
    assert!(b.require_actor(&Actor::parse("human:alice").unwrap(), Perm::RoeRead).is_err());
    b.register_principal(&owner(Some(&id_b)));
    b.require_actor(&Actor::parse("human:alice").unwrap(), Perm::RoeRead).unwrap();
}

#[test]
fn another_projects_principal_cannot_write_this_projects_audit_chain() {
    let a = service();
    let b = service();
    let id_a = a.project_id().unwrap();
    let id_b = b.project_id().unwrap();
    // At home it is written, and names the project.
    b.audit_principal(&owner(Some(&id_b)), "note", json!({}), "allow").unwrap();
    let before = b.audit_verify().unwrap();
    // A record made for a principal of A never enters B's chain.
    assert!(b.audit_principal(&owner(Some(&id_a)), "note", json!({}), "allow").is_err());
    assert_eq!(b.audit_verify().unwrap(), before, "nothing was appended");
}
