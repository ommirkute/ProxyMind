//! Presence: who on the team is looking at what right now (ADR-0025, step 3). In memory, no table.
//!
//! * **Ephemeral.** [`PresenceHub`] is a map from a presence id to `{ person, page, object, last seen }`, owned by the
//!   project's [`Service`]. A restart or a closed project empties it. Nothing is stored, exported, imported, audited or
//!   backed up.
//! * **The stream is the heartbeat** (ADR-0018: no polling, no client timer). A person is present **while their event
//!   stream with the `presence` topic is open**: the stream asks [`Service::presence_open`] once, gets a presence id and
//!   an RAII [`PresenceGuard`] whose drop removes the entry, and tells the client the id in its first event (`hello`).
//!   The stream task already wakes every two seconds to check its session; each wake calls [`Service::presence_tick`],
//!   which stamps the entry and runs the sweep when it is due. The sweep removes entries not stamped for
//!   [`PRESENCE_STALE`] (a stream that stopped waking: a laptop that went to sleep, a connection that half-died).
//! * **What a client says** is only that its view changed (`PUT /presence`): a `page` from the fixed list
//!   [`PRESENCE_PAGES`] (or `null` while the tab is hidden) and, optionally, an object `{ kind, id }` of kind `exchange` or
//!   `finding`. Never a URL, a query, a search text, a host, a path or a title: a field that is not in the list is refused
//!   (`422`), and the request body rejects any key it does not know. Two updates a second per presence id and thirty a
//!   minute per person (`429 presence_rate`).
//! * **One row per person.** Every tab has its own stream and presence id; the hub shows the person once, with one view
//!   per visible tab. Closing one tab leaves the person present through the other. A tab that has not told its view yet,
//!   or is hidden, counts as present but shows no view; a person with no view at all is "left" to everyone else.
//! * **What is published** is `PresenceChanged { user, name, views }` on the `presence` topic, an empty `views` meaning
//!   "left", coalesced to one event per person per 250 ms (the bus's progress pacing: the first goes at once, the newest
//!   held one when the window ends). At most [`PRESENCE_ENTRIES_MAX`] entries per project and
//!   [`PRESENCE_STREAMS_PER_PERSON`] streams per person (`429`).
//! * **Who.** [`Perm::PresenceUse`] is for owners and testers, and people only: a viewer neither appears nor sees anyone, an
//!   agent, plugin, scanner or capture token never does. A person may opt out (`presence_share`, an account preference the
//!   project host reads through the [`MemberDirectory`](crate::MemberDirectory)), and an owner can switch it off for the
//!   project (`presence.enabled`); either way the stream still opens, no entry is made and its `hello` carries `null`.
//!   By default the project switch is on once the project has two working members. Single-user mode has no hub.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use pm_policy::Actor;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::access::Perm;
use crate::events::{Bus, Event, Rate};
use crate::{Result, Service, ServiceError};

/// The project setting an owner's switch is kept in: `true` or `false`. Missing means "on once there are two working members".
pub const PRESENCE_SETTING: &str = "presence.enabled";

/// The pages a view may name, as the web UI names them. Anything else is refused: a page is never a URL or a title.
/// (Account, administration, project list and assistant pages are not here on purpose: they are about one person, not
/// the team's work.)
pub const PRESENCE_PAGES: [&str; 34] = [
    "overview",
    "search",
    "findings",
    "evidence",
    "issues",
    "scans",
    "approvals",
    "audit",
    "sitemap",
    "model",
    "engage",
    "engagement",
    "intercept",
    "history",
    "wshistory",
    "streams",
    "rules",
    "setup",
    "aiscan",
    "replay",
    "fuzzer",
    "workflows",
    "authz",
    "collaborator",
    "organizer",
    "tools",
    "checks",
    "plugins",
    "library",
    "sessions",
    "network",
    "integrations",
    "trust",
    "about",
];

/// The kinds of object a view may name.
pub const PRESENCE_OBJECT_KINDS: [&str; 2] = ["exchange", "finding"];

/// An entry nobody stamped for this long is removed by the sweep.
pub const PRESENCE_STALE: Duration = Duration::from_secs(30);
/// The sweep runs at most this often (driven by the stream wakes and by `GET /presence`).
const SWEEP_EVERY: Duration = Duration::from_secs(5);
/// Entries (tabs) one project's hub holds.
pub const PRESENCE_ENTRIES_MAX: usize = 200;
/// Streams (tabs) one person may have with presence.
pub const PRESENCE_STREAMS_PER_PERSON: usize = 8;
/// Updates one presence id may send in a second, and one person in a minute.
const PUT_PER_ID: usize = 2;
const PUT_PER_PERSON: usize = 30;
const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);

/// The object a view is about.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PresenceObject {
    /// `exchange` or `finding`.
    #[schemars(extend("enum" = ["exchange", "finding"]))]
    pub kind: String,
    /// The object's id (at least 1).
    pub id: i64,
}

/// What one tab is looking at: a page of the fixed list and perhaps one object on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PresenceView {
    /// A page of the fixed list (`history`, `findings`, `issues`, `replay`, `organizer`, ...).
    pub page: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<PresenceObject>,
}

/// Body of `PUT /presence`: the view of one tab, sent only when it changes.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PresenceUpdate {
    /// The id the stream's `hello` event gave this tab.
    pub presence_id: String,
    /// A page of the fixed list, or `null` while the tab is hidden ("away"). Never a URL or a title.
    #[serde(default)]
    pub page: Option<String>,
    /// The exchange or finding the tab has open on that page, if any. Needs a page.
    #[serde(default)]
    pub object: Option<PresenceObject>,
}

/// One person in presence: the same for every tab they have open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PresenceRow {
    /// The account id.
    pub user: String,
    /// The handle.
    pub name: String,
    /// One view per visible tab.
    pub views: Vec<PresenceView>,
    /// Whether this is the caller.
    pub you: bool,
}

/// Whether presence is on for the project, and what an owner chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PresenceState {
    /// Whether the project shows presence now: the owner's choice, or by default whether it has two working members; never
    /// in single-user mode.
    pub enabled: bool,
    /// What an owner set (`null`: never set, the default applies).
    pub set: Option<bool>,
}

/// Answer of `GET /presence`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct PresenceList {
    #[serde(flatten)]
    pub state: PresenceState,
    /// Who is here now, one row per person with at least one visible tab, ordered by handle.
    pub rows: Vec<PresenceRow>,
}

/// Body of `PUT /presence/settings`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PresenceSettings {
    /// Presence on or off for the whole project.
    pub enabled: bool,
}

fn refused(code: &'static str, message: &str) -> ServiceError {
    ServiceError::Unprocessable { code, message: message.into(), preview: None }
}

/// The view a request names, checked against the fixed lists. `None` means hidden.
fn checked_view(page: Option<&str>, object: Option<&PresenceObject>) -> Result<Option<PresenceView>> {
    let Some(page) = page else {
        return match object {
            None => Ok(None),
            Some(_) => Err(refused("presence_object", "an object needs a page")),
        };
    };
    let Some(page) = PRESENCE_PAGES.iter().find(|p| **p == page) else {
        // The text is not echoed: it may be a URL or a title somebody should not see in a log.
        return Err(refused("presence_page", "page is not one of the pages presence can name"));
    };
    let object = match object {
        None => None,
        Some(o) => {
            let Some(kind) = PRESENCE_OBJECT_KINDS.iter().find(|k| **k == o.kind) else {
                return Err(refused("presence_object", "an object is an exchange or a finding"));
            };
            if o.id < 1 {
                return Err(refused("presence_object", "an object needs its id"));
            }
            Some(PresenceObject { kind: (*kind).to_string(), id: o.id })
        }
    };
    Ok(Some(PresenceView { page: (*page).to_string(), object }))
}

struct Entry {
    /// Creation order: a person's views are listed in the order their tabs opened.
    seq: u64,
    user: String,
    name: String,
    view: Option<PresenceView>,
    seen: Instant,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<String, Entry>,
    next_seq: u64,
    by_id: HashMap<String, VecDeque<Instant>>,
    by_user: HashMap<String, VecDeque<Instant>>,
    last_sweep: Option<Instant>,
}

/// Keeps `window` to the updates inside `span` and says whether one more fits.
fn fits(window: &mut VecDeque<Instant>, now: Instant, span: Duration, max: usize) -> bool {
    while window.front().is_some_and(|t| now.duration_since(*t) >= span) {
        window.pop_front();
    }
    window.len() < max
}

/// The hub: every tab with a presence stream, in memory.
pub(crate) struct PresenceHub {
    bus: Arc<Bus>,
    inner: parking_lot::Mutex<Inner>,
    /// Added to the clock, so a test can age entries without waiting (`Service::presence_advance_clock`).
    skew_ms: AtomicU64,
}

impl PresenceHub {
    pub(crate) fn new(bus: Arc<Bus>) -> Arc<Self> {
        Arc::new(Self { bus, inner: parking_lot::Mutex::default(), skew_ms: AtomicU64::new(0) })
    }

    fn now(&self) -> Instant {
        Instant::now() + Duration::from_millis(self.skew_ms.load(Ordering::Relaxed))
    }

    /// Publishes what `user` shows now: their views in tab order, or "left" when there are none. The hub's lock is held by
    /// the caller, so two changes of one person reach the bus in the order they were made.
    fn publish_user(&self, inner: &Inner, user: &str, name: &str) {
        let mut tabs: Vec<&Entry> = inner.entries.values().filter(|e| e.user == user).collect();
        tabs.sort_by_key(|e| e.seq);
        let views: Vec<PresenceView> = tabs.into_iter().filter_map(|e| e.view.clone()).collect();
        let rate = if views.is_empty() { Rate::Last } else { Rate::Limited };
        let event = Event::PresenceChanged { user: user.to_string(), name: name.to_string(), views };
        self.bus.publish_rated(&format!("presence:{user}"), event, None, rate);
    }

    /// The views of `user`, for comparing before and after a change.
    fn views_of(inner: &Inner, user: &str) -> Vec<(u64, PresenceView)> {
        let mut v: Vec<(u64, PresenceView)> =
            inner.entries.values().filter(|e| e.user == user).filter_map(|e| Some((e.seq, e.view.clone()?))).collect();
        v.sort_by_key(|(s, _)| *s);
        v
    }

    /// Adds a tab for `user` and returns its presence id. It shows nothing until it says its view.
    fn open(&self, user: &str, name: &str) -> Result<String> {
        let mut inner = self.inner.lock();
        if inner.entries.len() >= PRESENCE_ENTRIES_MAX {
            return Err(refused("presence_full", "this project already shows as many people as presence can hold"));
        }
        if inner.entries.values().filter(|e| e.user == user).count() >= PRESENCE_STREAMS_PER_PERSON {
            return Err(refused("presence_streams", "this person already has as many presence streams as are allowed"));
        }
        let mut b = [0u8; 12];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
        let id = format!("pr_{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
        inner.next_seq += 1;
        let entry = Entry { seq: inner.next_seq, user: user.into(), name: name.into(), view: None, seen: self.now() };
        inner.entries.insert(id.clone(), entry);
        Ok(id)
    }

    /// Removes a tab (its stream ended, or it was swept) and publishes the person's new state if it was visible.
    fn leave(&self, id: &str) {
        let mut inner = self.inner.lock();
        inner.by_id.remove(id);
        if let Some(e) = inner.entries.remove(id)
            && e.view.is_some()
        {
            self.publish_user(&inner, &e.user, &e.name);
        }
    }

    /// Stamps a tab as alive; `false` when the hub has no such entry any more (it was swept, or presence was switched off).
    fn touch(&self, id: &str) -> bool {
        let now = self.now();
        match self.inner.lock().entries.get_mut(id) {
            Some(e) => {
                e.seen = now;
                true
            }
            None => false,
        }
    }

    /// Sets a tab's view. The tab must be `user`'s own (any other id is as if it did not exist).
    fn set_view(&self, user: &str, id: &str, view: Option<PresenceView>) -> Result<()> {
        let now = self.now();
        let mut inner = self.inner.lock();
        let Some(entry) = inner.entries.get(id).filter(|e| e.user == user) else {
            return Err(ServiceError::NotFound("presence id".into()));
        };
        let name = entry.name.clone();
        let inner = &mut *inner;
        let mut by_id = inner.by_id.remove(id).unwrap_or_default();
        let mut by_user = inner.by_user.remove(user).unwrap_or_default();
        let room = fits(&mut by_id, now, SECOND, PUT_PER_ID) & fits(&mut by_user, now, MINUTE, PUT_PER_PERSON);
        if room {
            by_id.push_back(now);
            by_user.push_back(now);
        }
        inner.by_id.insert(id.to_string(), by_id);
        inner.by_user.insert(user.to_string(), by_user);
        if !room {
            return Err(ServiceError::Unprocessable {
                code: "presence_rate",
                message: "presence updates are limited to two a second for a tab and thirty a minute for a person"
                    .into(),
                preview: None,
            });
        }
        let before = Self::views_of(inner, user);
        if let Some(e) = inner.entries.get_mut(id) {
            e.view = view;
            e.seen = now;
        }
        if Self::views_of(inner, user) != before {
            self.publish_user(inner, user, &name);
        }
        Ok(())
    }

    /// One row per person with at least one visible tab, ordered by handle.
    fn rows(&self, me: &str) -> Vec<PresenceRow> {
        let inner = self.inner.lock();
        let mut by: BTreeMap<(String, String), Vec<(u64, PresenceView)>> = BTreeMap::new();
        for e in inner.entries.values() {
            if let Some(v) = &e.view {
                by.entry((e.name.to_ascii_lowercase(), e.user.clone())).or_default().push((e.seq, v.clone()));
            }
        }
        by.into_iter()
            .map(|((_, user), mut tabs)| {
                tabs.sort_by_key(|(s, _)| *s);
                let name = inner.entries.values().find(|e| e.user == user).map(|e| e.name.clone()).unwrap_or_default();
                PresenceRow { you: user == me, user, name, views: tabs.into_iter().map(|(_, v)| v).collect() }
            })
            .collect()
    }

    /// Removes every entry of `user` (they left the team, turned sharing off, or lost the right to see presence).
    fn forget_user(&self, user: &str) {
        let mut inner = self.inner.lock();
        let gone: Vec<String> =
            inner.entries.iter().filter(|(_, e)| e.user == user).map(|(id, _)| id.clone()).collect();
        let mut name = None;
        let mut visible = false;
        for id in gone {
            inner.by_id.remove(&id);
            if let Some(e) = inner.entries.remove(&id) {
                visible |= e.view.is_some();
                name = Some(e.name);
            }
        }
        if visible && let Some(name) = name {
            self.publish_user(&inner, user, &name);
        }
    }

    /// Empties the hub, telling everyone who showed that they left (the owner switched presence off, or the project closed).
    fn clear(&self) {
        let mut inner = self.inner.lock();
        let people: BTreeMap<String, (String, bool)> = inner.entries.values().fold(BTreeMap::new(), |mut m, e| {
            let slot = m.entry(e.user.clone()).or_insert((e.name.clone(), false));
            slot.1 |= e.view.is_some();
            m
        });
        inner.entries.clear();
        inner.by_id.clear();
        for (user, (name, visible)) in people {
            if visible {
                self.publish_user(&inner, &user, &name);
            }
        }
    }

    /// Removes the entries nobody stamped for [`PRESENCE_STALE`], and the rate windows nobody used for a minute. Returns how
    /// many entries went.
    fn sweep(&self) -> usize {
        let now = self.now();
        let mut inner = self.inner.lock();
        inner.last_sweep = Some(now);
        let stale: Vec<String> = inner
            .entries
            .iter()
            .filter(|(_, e)| now.duration_since(e.seen) >= PRESENCE_STALE)
            .map(|(id, _)| id.clone())
            .collect();
        let mut people: BTreeMap<String, (String, bool)> = BTreeMap::new();
        for id in &stale {
            inner.by_id.remove(id);
            if let Some(e) = inner.entries.remove(id) {
                let slot = people.entry(e.user).or_insert((e.name, false));
                slot.1 |= e.view.is_some();
            }
        }
        for (user, (name, visible)) in people {
            if visible {
                self.publish_user(&inner, &user, &name);
            }
        }
        let live: std::collections::HashSet<String> = inner.entries.keys().cloned().collect();
        inner.by_id.retain(|id, w| live.contains(id) && w.back().is_some_and(|t| now.duration_since(*t) < MINUTE));
        inner.by_user.retain(|_, w| w.back().is_some_and(|t| now.duration_since(*t) < MINUTE));
        stale.len()
    }

    /// Runs the sweep when it has not run for [`SWEEP_EVERY`].
    fn sweep_if_due(&self) {
        let due = {
            let now = self.now();
            self.inner.lock().last_sweep.is_none_or(|t| now.duration_since(t) >= SWEEP_EVERY)
        };
        if due {
            self.sweep();
        }
    }

    fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }
}

/// A tab's place in the hub, held by its event stream: the entry goes when the guard is dropped, whatever ended the stream.
pub struct PresenceGuard {
    hub: Arc<PresenceHub>,
    id: String,
}

impl PresenceGuard {
    /// The presence id the stream's `hello` event tells the client.
    pub fn id(&self) -> &str {
        &self.id
    }
}

impl Drop for PresenceGuard {
    fn drop(&mut self) {
        self.hub.leave(&self.id);
    }
}

impl std::fmt::Debug for PresenceGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresenceGuard").finish_non_exhaustive()
    }
}

impl Service {
    /// Whether this project can have presence at all: a project server (server-mode access control or a member
    /// directory). Single-user mode has one person, so no hub.
    fn presence_possible(&self) -> bool {
        self.access_control() || self.comments.has_directory()
    }

    /// What an owner set for the project, if anything.
    fn presence_set_by_owner(&self) -> Option<bool> {
        match self.store.read(|s| s.get_setting(PRESENCE_SETTING)).ok().flatten().as_deref() {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => None,
        }
    }

    fn presence_state_now(&self) -> PresenceState {
        let set = self.presence_set_by_owner();
        let enabled = self.presence_possible() && set.unwrap_or_else(|| self.working_members().len() >= 2);
        PresenceState { enabled, set }
    }

    /// Opens a presence entry for the person behind a stream with the `presence` topic. `Ok(None)` when presence makes no
    /// entry for them: single-user mode, the project switched it off, or they opted out (the stream still opens; its
    /// `hello` says `null`). `Err` for a caller who may not use presence, and `429` past the entry and per-person caps.
    /// The guard removes the entry when it is dropped.
    pub fn presence_open(&self, actor: &Actor) -> Result<Option<PresenceGuard>> {
        self.require_actor(actor, Perm::PresenceUse)?;
        let p = self.principal_of(actor);
        let Some(user) = p.user_id else { return Ok(None) };
        if !self.presence_state_now().enabled {
            return Ok(None);
        }
        if self.comments.directory().is_some_and(|d| !d.shares_presence(&user)) {
            return Ok(None);
        }
        let id = self.presence.open(&user, &p.actor.name)?;
        Ok(Some(PresenceGuard { hub: self.presence.clone(), id }))
    }

    /// What a presence stream does each time it wakes (every two seconds): stamps its entry as alive and runs the sweep when
    /// it is due. `false` when the entry is gone (swept, or the project switched presence off) or its person may no longer
    /// use presence (demoted), in which case the entry is removed and the stream carries on as a plain event stream.
    pub fn presence_tick(&self, actor: &Actor, id: &str) -> bool {
        let allowed = self.require_actor(actor, Perm::PresenceUse).is_ok();
        self.presence.sweep_if_due();
        if !allowed {
            self.presence.leave(id);
            return false;
        }
        self.presence.touch(id)
    }

    /// Sets the view of one tab: `PUT /presence`. See [`PresenceUpdate`]. An id that is not the caller's own, or that is gone,
    /// is `404`; a page or object outside the fixed lists is `422`; too many updates is `429 presence_rate`.
    pub fn presence_set(&self, actor: &Actor, req: &PresenceUpdate) -> Result<()> {
        self.require_actor(actor, Perm::PresenceUse)?;
        // Single-user mode has no accounts and so no hub: there is no such presence id.
        let Some(user) = self.principal_of(actor).user_id else {
            return Err(ServiceError::NotFound("presence id".into()));
        };
        if req.presence_id.len() > 64 {
            return Err(refused("presence_id", "presence_id is longer than any presence id"));
        }
        let view = checked_view(req.page.as_deref(), req.object.as_ref())?;
        self.presence.set_view(&user, &req.presence_id, view)
    }

    /// Who is here now, and whether presence is on: `GET /presence`.
    pub fn presence_list(&self, actor: &Actor) -> Result<PresenceList> {
        self.require_actor(actor, Perm::PresenceUse)?;
        // Single-user mode has no accounts: nobody to be present with, so an empty list rather than an error.
        let user = self.principal_of(actor).user_id.unwrap_or_default();
        self.presence.sweep_if_due();
        let state = self.presence_state_now();
        let rows = if state.enabled { self.presence.rows(&user) } else { Vec::new() };
        Ok(PresenceList { state, rows })
    }

    /// An owner's switch for the whole project: `PUT /presence/settings`. Turning it off empties the hub at once (everyone
    /// shown is told they left); turning it on again takes effect for streams opened from then on. Audited.
    pub fn presence_settings_set(&self, actor: &Actor, enabled: bool) -> Result<PresenceState> {
        self.require_actor(actor, Perm::MembersManage)?;
        let p = self.principal_of(actor);
        self.store.write(|s| s.set_setting(PRESENCE_SETTING, if enabled { "true" } else { "false" }))?;
        self.audit_principal(&p, "presence_project_set", json!({ "enabled": enabled }), "allow")?;
        if !enabled {
            self.presence.clear();
        }
        Ok(self.presence_state_now())
    }

    /// A person's presence preference changed (the account route told every open project): turning sharing off removes
    /// their entries now; turning it on shows from their next stream.
    pub fn presence_pref_changed(&self, user_id: &str, share: bool) {
        if !share {
            self.presence.forget_user(user_id);
        }
    }

    /// Removes a person from presence (they were demoted to viewer or removed from the project).
    pub(crate) fn presence_forget_user(&self, user_id: &str) {
        self.presence.forget_user(user_id);
    }

    /// Empties the hub (the project is closing).
    pub(crate) fn presence_close(&self) {
        self.presence.clear();
    }

    /// Runs the sweep now, whatever the time since the last one; returns how many entries it removed. For tests and tools.
    #[doc(hidden)]
    pub fn presence_sweep_now(&self) -> usize {
        self.presence.sweep()
    }

    /// Moves the hub's clock forward, so a test can age entries past [`PRESENCE_STALE`] without waiting.
    #[doc(hidden)]
    pub fn presence_advance_clock(&self, by: Duration) {
        self.presence.skew_ms.fetch_add(u64::try_from(by.as_millis()).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    /// How many tabs the hub holds (visible or not). For tests.
    #[doc(hidden)]
    pub fn presence_entries(&self) -> usize {
        self.presence.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_view_is_checked_against_the_fixed_lists() {
        assert_eq!(checked_view(None, None).unwrap(), None);
        let v = checked_view(Some("findings"), Some(&PresenceObject { kind: "finding".into(), id: 12 })).unwrap();
        assert_eq!(v.unwrap().page, "findings");
        for bad in ["https://x.example/a", "Findings", "findings ", "", "account", "a".repeat(5000).as_str()] {
            assert!(
                matches!(checked_view(Some(bad), None), Err(ServiceError::Unprocessable { code: "presence_page", .. })),
                "{bad:?}"
            );
        }
        let obj = |kind: &str, id: i64| PresenceObject { kind: kind.into(), id };
        for o in [obj("url", 1), obj("exchange", 0), obj("finding", -3), obj("", 1)] {
            assert!(matches!(
                checked_view(Some("history"), Some(&o)),
                Err(ServiceError::Unprocessable { code: "presence_object", .. })
            ));
        }
        assert!(checked_view(None, Some(&obj("exchange", 1))).is_err(), "an object needs a page");
    }

    #[test]
    fn every_page_is_a_plain_lower_case_word() {
        let mut seen = std::collections::HashSet::new();
        for p in PRESENCE_PAGES {
            assert!(p.bytes().all(|b| b.is_ascii_lowercase()), "{p}");
            assert!(seen.insert(p), "{p} twice");
        }
    }
}
