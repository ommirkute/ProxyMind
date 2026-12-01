//! Assignment of findings and Organizer items (ADR-0025, step 2).
//!
//! One **person** holds an item: a member of the project with the role `owner` or `tester`, never a token, agent,
//! plugin or viewer. What can be assigned is a finding (by id) or an Organizer item (by id: an exchange is assigned by
//! putting it in the Organizer). The rules in one place:
//!
//! * **Who.** `AssignmentsRead` and `AssignmentsWrite` are for owners and testers and for people only: a viewer cannot
//!   see or change assignments, and an agent cannot assign, claim, read or move (the roster of a team is not something
//!   an agent needs; handing work to an agent is a person's act through the normal tools). An owner or tester assigns
//!   and reassigns any item to any working member, takes an item themselves, and moves its state, whoever holds it.
//! * **State** is `open`, `in_progress`, `review` or `done`, separate from a finding's verdict (`done` closes nothing).
//!   A new assignment starts `open`; any move between states is allowed; an item nobody holds is `open`.
//! * **One row** per target (`assignments`); two people assigning the same item end with one row and the last writer's
//!   name on it. The history is the audit chain: `assignment_set` (assigned, reassigned, unassigned), `assignment_state`
//!   and `assignment_released`, each with the principal, the target, the handles and the states. There is no free text
//!   anywhere in an assignment, so none is in an audit record, an event or a notification.
//! * **Leaving the team.** A demotion to `viewer` or a removal releases that person's items in one transaction
//!   (`principals_of_user_changed`): the assignee is cleared, the state goes back to `open`, and every item gets an
//!   `AssignmentChanged` event and an `assignment_released` audit record. A project host also sweeps once when it opens a
//!   project and when an account is disabled ([`Service::assignments_sweep`]), for the members that changed while the
//!   project was closed. Open work is never silently stuck with someone who cannot see it.
//! * **Single-user mode** has one implicit owner (`human:local`, handle `local`): the service still works (assigning to
//!   that person is allowed, for scripts and tests) and the members list has one entry; the UI hides the controls.
//!
//! A person asking for a handle gets `422` for a viewer, a token, a non-member or an unknown name, all alike.

use std::collections::HashSet;

use pm_core::now_ms;
use pm_policy::Actor;
use pm_store::{AssigneeFilter, AssignmentRow};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::access::{Perm, Principal, Role};
use crate::comments::Member;
use crate::events::Event;
use crate::{Result, Service, ServiceError};

/// The states an assignment can be in.
pub const ASSIGNMENT_STATES: [&str; 4] = ["open", "in_progress", "review", "done"];
/// What the single-user mode's one person is called.
const LOCAL_USER: &str = "human:local";
const LOCAL_HANDLE: &str = "local";
/// Who an event or audit record names for a release that no person asked for.
const SYSTEM: &str = "system";

/// Query of `GET /assignments`; every field narrows the list.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AssignmentsQuery {
    /// Only this kind of target: `finding` or `organizer`.
    #[schemars(extend("enum" = ["finding", "organizer"]))]
    pub kind: Option<String>,
    /// Only items held by this person: `me`, a member's handle, or `none` for items nobody holds.
    pub assignee: Option<String>,
    /// Only these states, comma-separated (`open,in_progress`).
    pub state: Option<String>,
}

/// Body of `PUT /assignments/{kind}/{id}`: what to change; at least one field.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AssignmentSet {
    /// Hand the item to this member (an owner or tester), by handle. A different person than now starts a new assignment
    /// (state `open` unless `state` says otherwise); the same person changes nothing but the state.
    pub assignee: Option<String>,
    /// Take the item away from whoever holds it (state back to `open`). Not together with `assignee`.
    pub unassign: bool,
    /// Move the item to this state: `open`, `in_progress`, `review` or `done`. The item must be held by someone.
    #[schemars(extend("enum" = ["open", "in_progress", "review", "done"]))]
    pub state: Option<String>,
}

/// An assignment as the caller sees it. There is no title or text in it: join it with the finding or Organizer item.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct AssignmentView {
    /// `finding` or `organizer`.
    pub target_kind: String,
    /// The finding's or Organizer item's id.
    pub target_id: i64,
    /// The holder's handle; `null` when nobody holds it.
    pub assignee: Option<String>,
    /// `open`, `in_progress`, `review` or `done` (always `open` while nobody holds it).
    pub state: String,
    /// The handle of whoever made the last assignment.
    pub assigned_by: String,
    pub assigned_ms: i64,
    pub updated_ms: i64,
    /// Whether the caller holds it.
    pub mine: bool,
    /// For an item that came in with a project file: the handle the file said, as a label (nobody of this server holds it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imported_from: Option<String>,
}

/// A member an item can be assigned to.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct AssignableMember {
    pub user_id: String,
    /// What `assignee` names.
    pub handle: String,
    /// `owner` or `tester`.
    pub role: String,
    /// Whether this is the caller.
    pub you: bool,
}

fn kind_of(s: &str) -> Result<&'static str> {
    match s {
        "finding" => Ok("finding"),
        "organizer" => Ok("organizer"),
        _ => Err(ServiceError::Invalid("kind must be finding or organizer".into())),
    }
}

fn state_of(s: &str) -> Result<&'static str> {
    ASSIGNMENT_STATES
        .iter()
        .find(|x| **x == s)
        .copied()
        .ok_or_else(|| ServiceError::Invalid(format!("state must be one of {}", ASSIGNMENT_STATES.join(", "))))
}

fn refused(code: &'static str, message: &str) -> ServiceError {
    ServiceError::Unprocessable { code, message: message.into(), preview: None }
}

/// The target as audit records and the log name it.
fn target_name(kind: &str, id: i64) -> String {
    format!("{kind}:{id}")
}

impl Service {
    /// Who the caller is for assignment: the account id and the handle. Server mode: the principal's account and the
    /// actor's name. Single-user mode has one implicit person, whatever a local actor is called.
    fn assignment_identity(&self, p: &Principal) -> (String, String) {
        if self.access_control() || self.comments.has_directory() {
            (p.user_id.clone().unwrap_or_else(|| p.actor.id()), p.actor.name.clone())
        } else {
            (LOCAL_USER.to_string(), LOCAL_HANDLE.to_string())
        }
    }

    /// The members an item can be assigned to: owners and testers whose account is active (server mode, from the
    /// directory the project host installs), or the one implicit owner in single-user mode.
    pub(crate) fn working_members(&self) -> Vec<Member> {
        match self.comments.directory() {
            Some(dir) => dir.members(&self.project_id).into_iter().filter(|m| m.role != Role::Viewer).collect(),
            None if !self.access_control() => {
                vec![Member { user_id: LOCAL_USER.into(), handle: LOCAL_HANDLE.into(), role: Role::Owner }]
            }
            None => Vec::new(),
        }
    }

    /// The working member a handle names (case does not matter). Single-user mode also takes `human:local`.
    fn member_by_handle(&self, handle: &str) -> Result<Member> {
        let wanted = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        let wanted = if !self.access_control() && !self.comments.has_directory() {
            wanted.strip_prefix("human:").unwrap_or(&wanted).to_string()
        } else {
            wanted
        };
        self.working_members().into_iter().find(|m| m.handle.to_ascii_lowercase() == wanted).ok_or_else(|| {
            refused(
                "assignee_not_assignable",
                "an item can only be assigned to a member of the project who is an owner or a tester",
            )
        })
    }

    /// The target exists.
    fn assignment_target(&self, kind: &'static str, id: i64) -> Result<()> {
        if id < 1 {
            return Err(ServiceError::Invalid("an assignment needs the target's id".into()));
        }
        let found = match kind {
            "finding" => self.store.read(|db| db.finding_url(id))?.is_some(),
            _ => self.store.read(|db| db.row("organizer", id))?.is_some(),
        };
        if found { Ok(()) } else { Err(ServiceError::NotFound(format!("{kind} {id}"))) }
    }

    fn assignment_view(row: &AssignmentRow, me: &str) -> AssignmentView {
        AssignmentView {
            target_kind: row.target_kind.clone(),
            target_id: row.target_id,
            assignee: row.assignee_user.as_ref().map(|_| row.assignee_name.clone()),
            state: row.state.clone(),
            assigned_by: row.assigned_by.clone(),
            assigned_ms: row.assigned_ms,
            updated_ms: row.updated_ms,
            mine: row.assignee_user.as_deref() == Some(me),
            imported_from: (row.assignee_user.is_none() && !row.assignee_name.is_empty())
                .then(|| row.assignee_name.clone()),
        }
    }

    fn publish_assignment(&self, row: &AssignmentRow, by: &str) {
        self.bus.publish(
            Event::AssignmentChanged {
                target_kind: row.target_kind.clone(),
                target_id: row.target_id,
                assignee: row.assignee_user.as_ref().map(|_| row.assignee_name.clone()),
                state: row.state.clone(),
                by: by.to_string(),
            },
            None,
        );
    }

    /// The members an item can be assigned to (people with a working role only).
    pub fn assignable_members(&self, actor: &Actor) -> Result<Vec<AssignableMember>> {
        self.require_actor(actor, Perm::AssignmentsRead)?;
        let (me, _) = self.assignment_identity(&self.principal_of(actor));
        let mut members: Vec<AssignableMember> = self
            .working_members()
            .into_iter()
            .map(|m| AssignableMember {
                you: m.user_id == me,
                role: m.role.name().into(),
                user_id: m.user_id,
                handle: m.handle,
            })
            .collect();
        members.sort_by_key(|a| a.handle.to_ascii_lowercase());
        Ok(members)
    }

    /// Assignments, most recently changed first: all of them, or narrowed by kind, holder and state (`assignee=me` and
    /// `state=open,in_progress` is "my work").
    pub fn assignments_list(&self, actor: &Actor, q: &AssignmentsQuery) -> Result<Vec<AssignmentView>> {
        self.require_actor(actor, Perm::AssignmentsRead)?;
        let (me, _) = self.assignment_identity(&self.principal_of(actor));
        let kind = q.kind.as_deref().map(kind_of).transpose()?;
        let who = match q.assignee.as_deref().map(str::trim) {
            None | Some("") => AssigneeFilter::Any,
            Some("me") => AssigneeFilter::User(me.clone()),
            Some("none") => AssigneeFilter::Nobody,
            Some(h) => AssigneeFilter::User(
                self.member_by_handle(h)
                    .map_err(|_| ServiceError::Invalid("assignee must be me, none or the handle of a member".into()))?
                    .user_id,
            ),
        };
        let states = match q.state.as_deref() {
            None | Some("") => Vec::new(),
            Some(s) => s.split(',').map(|x| state_of(x.trim()).map(String::from)).collect::<Result<Vec<_>>>()?,
        };
        let rows = self.store.read(|db| db.list_assignments(kind, &who, &states))?;
        Ok(rows.iter().map(|r| Self::assignment_view(r, &me)).collect())
    }

    /// Assigns, reassigns or unassigns an item and moves its state; see [`AssignmentSet`]. A request that changes nothing
    /// is answered with the item as it is, without an audit record or an event.
    pub fn assignment_set(&self, actor: &Actor, kind: &str, id: i64, req: &AssignmentSet) -> Result<AssignmentView> {
        self.require_actor(actor, Perm::AssignmentsWrite)?;
        let _one_at_a_time = self.comments.assigning.lock();
        let p = self.principal_of(actor);
        let (me, my_handle) = self.assignment_identity(&p);
        let kind = kind_of(kind)?;
        if req.assignee.is_none() && !req.unassign && req.state.is_none() {
            return Err(ServiceError::Invalid("say what to change: assignee, unassign or state".into()));
        }
        if req.assignee.is_some() && req.unassign {
            return Err(ServiceError::Invalid("assignee and unassign cannot go together".into()));
        }
        if req.unassign && req.state.is_some() {
            return Err(ServiceError::Invalid("unassign and state cannot go together".into()));
        }
        let state = req.state.as_deref().map(state_of).transpose()?;
        self.assignment_target(kind, id)?;
        let new_holder = req.assignee.as_deref().map(|h| self.member_by_handle(h)).transpose()?;

        let now = now_ms();
        let before = self.store.read(|db| db.get_assignment(kind, id))?;
        let none = |by: &str| AssignmentRow {
            target_kind: kind.into(),
            target_id: id,
            assignee_user: None,
            assignee_name: String::new(),
            state: "open".into(),
            assigned_by: by.into(),
            assigned_ms: now,
            updated_ms: now,
        };
        let current = before.clone().unwrap_or_else(|| none(&my_handle));
        let held = current.assignee_user.is_some();
        let mut next = current.clone();
        let mut handed = false;
        if req.unassign {
            if held {
                next = AssignmentRow { assigned_by: my_handle.clone(), ..none(&my_handle) };
                handed = true;
            }
        } else if let Some(m) = &new_holder {
            if current.assignee_user.as_deref() != Some(m.user_id.as_str()) {
                next = AssignmentRow {
                    assignee_user: Some(m.user_id.clone()),
                    assignee_name: m.handle.clone(),
                    state: "open".into(),
                    assigned_by: my_handle.clone(),
                    assigned_ms: now,
                    ..current.clone()
                };
                handed = true;
            }
        } else if !held {
            return Err(refused("not_assigned", "assign the item to someone before moving its state"));
        }
        if let Some(s) = state {
            next.state = s.to_string();
        }
        if next == current {
            return Ok(Self::assignment_view(&current, &me));
        }
        next.updated_ms = now;
        self.store.write(|db| db.put_assignment(&next))?;

        let target = target_name(kind, id);
        let handle_of = |r: &AssignmentRow| r.assignee_user.as_ref().map(|_| r.assignee_name.clone());
        if handed {
            self.audit_principal(
                &p,
                "assignment_set",
                json!({
                    "target": target,
                    "assignee": handle_of(&next),
                    "from": handle_of(&current),
                    "state": next.state,
                }),
                "allow",
            )?;
        } else {
            self.audit_principal(
                &p,
                "assignment_state",
                json!({
                    "target": target,
                    "assignee": handle_of(&next),
                    "from": current.state,
                    "state": next.state,
                }),
                "allow",
            )?;
        }
        self.publish_assignment(&next, &my_handle);
        Ok(Self::assignment_view(&next, &me))
    }

    /// An Organizer item was deleted: its assignment goes with it, and the people watching are told it is unassigned.
    pub(crate) fn assignment_forget(&self, actor: &Actor, kind: &str, id: i64) {
        let Ok(Some(gone)) = self.store.write(|db| {
            let before = db.get_assignment(kind, id)?;
            db.delete_assignment(kind, id)?;
            Ok::<_, anyhow::Error>(before)
        }) else {
            return;
        };
        let name = self.assignment_identity(&self.principal_of(actor)).1;
        let freed = AssignmentRow { assignee_user: None, assignee_name: String::new(), state: "open".into(), ..gone };
        self.publish_assignment(&freed, &name);
    }

    /// Releases everything `user_id` holds: they were demoted to viewer or removed (`reason` is `demoted`, `removed` or
    /// `not_a_member`). One transaction clears the items; each gets an `assignment_released` audit record (the request's
    /// principal when there is one for this project, else the system) and one `AssignmentChanged` event.
    pub(crate) fn release_assignments_of(&self, user_id: &str, reason: &str) {
        let _one_at_a_time = self.comments.assigning.lock();
        let released = match self.store.write(|db| db.release_assignments_of(user_id, now_ms())) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("assignments of an account that left were not released: {e}");
                return;
            }
        };
        if released.is_empty() {
            return;
        }
        let by = self.request_principal_here();
        let by_name = by.as_ref().map_or(SYSTEM.to_string(), |p| p.actor.name.clone());
        for before in released {
            let detail = json!({
                "target": target_name(&before.target_kind, before.target_id),
                "from": before.assignee_name,
                "from_state": before.state,
                "reason": reason,
            });
            let written = match &by {
                Some(p) => self.audit_principal(p, "assignment_released", detail, "allow"),
                None => self.audit_with(None, "scanner:assignments", "assignment_released", detail, "allow"),
            };
            if let Err(e) = written {
                tracing::warn!("an assignment release was not audited: {e}");
            }
            let freed =
                AssignmentRow { assignee_user: None, assignee_name: String::new(), state: "open".into(), ..before };
            self.publish_assignment(&freed, &by_name);
        }
    }

    /// Releases the items of everyone who is no longer an owner or tester of the project, according to the member
    /// directory (an account that was disabled, or a member who was demoted or removed while the project was closed).
    /// Does nothing without a directory or when the directory cannot be read: an unreadable list must not free anyone's work.
    pub fn assignments_sweep(&self) {
        let Some(dir) = self.comments.directory() else { return };
        let Some(members) = dir.try_members(&self.project_id) else { return };
        let working: HashSet<String> =
            members.into_iter().filter(|m| m.role != Role::Viewer).map(|m| m.user_id).collect();
        let Ok(holders) = self.store.read(|db| db.assignee_users()) else { return };
        for user in holders.into_iter().filter(|u| !working.contains(u)) {
            self.release_assignments_of(&user, "not_a_member");
        }
    }
}
