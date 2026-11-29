//! The egress floor on the service side (ADR-0023, threat model F-23) and the refusals of host-local acts in hosted
//! mode.
//!
//! The floor itself is `pm_policy::Floor`, set with `Policy::set_floor`. It is enforced where connections are made:
//! `pm_replay::Sender` asks an [`Egress`] before it connects, on the host name, on every address the name resolved to
//! and on an upstream proxy (and its addresses). Every `Sender` made from this service's `Network` shares the
//! service's [`EgressHandle`], so the replay, race, scan, crawl, workflow, proof, identity login, stream and
//! WebSocket paths, the proxy, integrations, the assistant and OIDC discovery are all held to it, and a project's ROE
//! (scope, `deny_networks`, hostname overrides, upstream rules, redirects) cannot lift it.

use std::net::IpAddr;
use std::sync::Arc;

use pm_policy::{Floor, Policy};
use pm_replay::{Egress, EgressHandle, Network};

use crate::{Result, Service, ServiceError};

/// The policy's floor as an [`Egress`]: read live, so `Policy::set_floor` reaches senders already running.
struct PolicyEgress(Arc<Policy>, Arc<crate::hosted::HostedLimits>);

impl Egress for PolicyEgress {
    fn active(&self) -> bool {
        self.0.floor().is_active() || self.1.connections.read().is_some()
    }

    fn check_host(&self, host: &str) -> std::result::Result<(), String> {
        self.0.floor().check_host(host)
    }

    fn check_addrs(&self, addrs: &[IpAddr]) -> std::result::Result<(), String> {
        self.0.floor().check_addrs(addrs)
    }

    fn check_upstream(&self, host: &str) -> std::result::Result<(), String> {
        self.0.floor().check_upstream(host)
    }

    fn open_connection(&self) -> std::result::Result<Option<pm_replay::ConnectionSlot>, String> {
        let cap = self.1.connections.read().clone();
        match cap {
            None => Ok(None),
            Some(pool) => match pool.try_acquire() {
                Some(slot) => Ok(Some(Box::new(slot))),
                None => Err(format!(
                    "the server's limit of {} outbound connections at once is reached: retry in a moment",
                    pool.max()
                )),
            },
        }
    }
}

pub(crate) fn attach(net: &Network, policy: &Arc<Policy>, limits: &Arc<crate::hosted::HostedLimits>) {
    net.egress_handle().set(Some(Arc::new(PolicyEgress(policy.clone(), limits.clone()))));
}

impl Service {
    /// Sets the egress floor (a server does this at start and when its administrator changes the settings). Takes
    /// effect for the next connection of every sender of this project.
    pub fn set_egress_floor(&self, floor: Floor) {
        self.policy.set_floor(floor);
    }

    /// The floor in force.
    pub fn egress_floor(&self) -> Arc<Floor> {
        self.policy.floor()
    }

    /// The handle senders outside this crate (the assistant's) use to be held to the same floor.
    pub fn egress_handle(&self) -> EgressHandle {
        self.network().egress_handle()
    }

    /// Marks this process as a project server (`proxymind serve`): hosted mode. Acts that belong to the machine, not
    /// to a project, are then refused ([`Service::refuse_hosted`]): proxy listeners, a browser window, plugins and
    /// their hooks, Collaborator listeners, update settings. Single-user mode (the default) is unchanged.
    pub fn set_hosted(&self, on: bool) {
        self.trust.set_hosted(on);
    }

    /// Whether this process is a project server.
    pub fn hosted(&self) -> bool {
        self.trust.is_hosted()
    }

    /// Refuses `what` on a project server, naming it. Called after the role check, so a person without the right
    /// still gets the access answer.
    pub(crate) fn refuse_hosted(&self, what: &str) -> Result<()> {
        if self.hosted() {
            return Err(ServiceError::Forbidden(format!(
                "{what} is not available on a project server: it acts on the server's machine, which is not a \
                 project owner's to use (run it on your own machine, or ask the server's administrator)"
            )));
        }
        Ok(())
    }
}
