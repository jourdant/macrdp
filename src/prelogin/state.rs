//! Pure broker policy. The caller serializes events, supplies monotonic time,
//! and executes all returned actions before processing the next event.
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::config::{GuardSettings, PreloginConfig};
use crate::auth_guard::{guard_key, AuthGuardCore, Decision, Outcome};

const MAX_PENDING: usize = 4;
const PER_IP: usize = 2;
const STALLED: Duration = Duration::from_secs(3);
pub(super) const PREAUTH: Duration = Duration::from_secs(15);
const HANDOVER: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerRole {
    LoginWindowHelper,
    AquaAgent,
    PreloginWorker,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerdictOutcome {
    Accepted,
    Refused,
    Neutral,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ConsoleSnapshot {
    pub on_console_sessions: Vec<ConsoleSession>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleSession {
    pub uid: Option<u32>,
    pub uuid: Option<String>,
    pub login_done: bool,
    pub audit_session_id: Option<u32>,
}

impl ConsoleSession {
    pub fn is_login_window(&self) -> bool {
        !self.login_done && matches!(self.uid, None | Some(0 | 88))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    Boot,
    AmbiguousConsole,
    UnauthorizedConsoleUser,
    TransitionExpired,
    HelperError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Closed { reason: CloseReason },
    LoginWindow { generation: u64, helper_pid: u32 },
    Transition { generation: u64, deadline: Instant },
    AuthorizedConsole { generation: u64, agent_pid: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeReason {
    ConsoleChanged,
    PeerExited,
    Closed(CloseReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokerAction {
    /// Shutdown both retained bridge ends and revoke peer registrations,
    /// independently of whether the control message can be delivered.
    RevokeAll {
        generation: u64,
        reason: RevokeReason,
    },
    GrantBridge {
        conn_id: u64,
    },
    /// Includes both retained bridge ends, if attached.
    ShutdownConn {
        conn_id: u64,
    },
    KillWorker {
        conn_id: u64,
    },
    SetSleepAssertion(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthBucket {
    Prelogin,
    Desktop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Unavailable,
    Capacity,
    Guard(Decision),
}

/// Keep this on the assigned control channel. Never build it from wire data.
/// Worker channels hold one ticket, Aqua indexes its own by connection ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub conn_id: u64,
    pub generation: u64,
    pub role: PeerRole,
}

struct Connection {
    assignment: Assignment,
    peer: SocketAddr,
    bucket: AuthBucket,
    deadline: Option<Instant>, // None only after an Accepted verdict
}

pub struct BrokerCore {
    state: State,
    generation: u64,
    console: Option<ConsoleSession>,
    authorized_uid: u32,
    authorized_uuid: String,
    prelogin: AuthGuardCore,
    desktop: AuthGuardCore,
    recent_handover: Option<(IpAddr, Instant, u8)>,
    next_id: u64,
    connections: BTreeMap<u64, Connection>,
}

impl BrokerCore {
    pub fn new(cfg: &PreloginConfig) -> Self {
        fn guard(g: GuardSettings) -> AuthGuardCore {
            AuthGuardCore::for_broker(
                g.rate_max,
                g.rate_window,
                g.lockout_threshold,
                g.lockout_base,
                g.lockout_max,
            )
        }
        Self {
            state: State::Closed {
                reason: CloseReason::Boot,
            },
            generation: 0,
            console: None,
            authorized_uid: cfg.authorized_uid,
            authorized_uuid: cfg.authorized_uuid.clone(),
            prelogin: guard(cfg.guard),
            desktop: guard(cfg.guard),
            recent_handover: None,
            next_id: 1,
            connections: BTreeMap::new(),
        }
    }

    pub fn state(&self) -> State {
        self.state
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn guard(&mut self, bucket: AuthBucket) -> &mut AuthGuardCore {
        match bucket {
            AuthBucket::Prelogin => &mut self.prelogin,
            AuthBucket::Desktop => &mut self.desktop,
        }
    }

    fn remove(&mut self, conn_id: u64, actions: &mut Vec<BrokerAction>) {
        if let Some(c) = self.connections.remove(&conn_id) {
            actions.push(BrokerAction::ShutdownConn { conn_id });
            if c.bucket == AuthBucket::Prelogin {
                actions.push(BrokerAction::KillWorker { conn_id });
            }
        }
    }

    fn revoke(&mut self, reason: RevokeReason, now: Instant) -> Vec<BrokerAction> {
        if reason == RevokeReason::ConsoleChanged {
            self.recent_handover = self
                .connections
                .values()
                .find(|c| {
                    c.bucket == AuthBucket::Prelogin
                        && c.deadline.is_none()
                        && self.console.as_ref().is_some_and(|s| s.login_done)
                })
                .map(|c| (guard_key(c.peer.ip()), now, 3));
        } else if matches!(
            reason,
            RevokeReason::Closed(
                CloseReason::AmbiguousConsole | CloseReason::UnauthorizedConsoleUser
            )
        ) {
            self.recent_handover = None;
        }
        self.generation += 1;
        let generation = self.generation;
        let mut actions = Vec::new();
        while let Some(&id) = self.connections.keys().next() {
            self.remove(id, &mut actions);
        }
        actions.push(BrokerAction::RevokeAll { generation, reason });
        if matches!(self.state, State::LoginWindow { .. }) {
            actions.push(BrokerAction::SetSleepAssertion(false));
        }
        self.state = match reason {
            RevokeReason::Closed(reason) => State::Closed { reason },
            _ => State::Transition {
                generation,
                deadline: now + HANDOVER,
            },
        };
        actions
    }

    /// Pass an empty snapshot after repeated read failures. A poll must neither
    /// extend a transition deadline nor resurrect a revoked registration.
    pub fn console_changed(
        &mut self,
        snapshot: ConsoleSnapshot,
        now: Instant,
    ) -> Vec<BrokerAction> {
        let session = match snapshot.on_console_sessions.as_slice() {
            [s] => Some(s),
            _ => None,
        };
        let reason = match session {
            None => Some(CloseReason::AmbiguousConsole),
            Some(s)
                if s.login_done
                    && (s.uid != Some(self.authorized_uid)
                        || !s.uuid.as_ref().is_some_and(|uuid| {
                            uuid.eq_ignore_ascii_case(&self.authorized_uuid)
                        })) =>
            {
                Some(CloseReason::UnauthorizedConsoleUser)
            }
            Some(s) if !s.login_done && !s.is_login_window() => Some(CloseReason::AmbiguousConsole),
            _ => None,
        };
        if let Some(reason) = reason {
            self.console = None;
            if self.state == (State::Closed { reason }) {
                return vec![];
            }
            return self.revoke(RevokeReason::Closed(reason), now);
        }
        if self.console.as_ref() == session {
            return self.tick(now);
        }
        self.console = session.cloned();
        self.revoke(RevokeReason::ConsoleChanged, now)
    }

    /// Call only after peer code, expected EUID and protocol version checks
    /// and an independent fresh console read. A helper must also be ready.
    pub fn register(
        &mut self,
        generation: u64,
        role: PeerRole,
        pid: u32,
        asid: u32,
    ) -> Option<Vec<BrokerAction>> {
        if generation != self.generation
            || pid == 0
            || !self.matches_asid(asid)
            || !matches!(self.state, State::Transition { .. } | State::Closed { .. })
        {
            return None;
        }
        match (self.console.as_ref()?.login_done, role) {
            (false, PeerRole::LoginWindowHelper) => {
                self.state = State::LoginWindow {
                    generation,
                    helper_pid: pid,
                };
                Some(vec![BrokerAction::SetSleepAssertion(true)])
            }
            (true, PeerRole::AquaAgent) => {
                self.state = State::AuthorizedConsole {
                    generation,
                    agent_pid: pid,
                };
                Some(vec![])
            }
            _ => None,
        }
    }

    pub fn peer_exited(&mut self, generation: u64, pid: u32, now: Instant) -> Vec<BrokerAction> {
        match self.state {
            State::LoginWindow { helper_pid: p, .. }
            | State::AuthorizedConsole { agent_pid: p, .. }
                if p == pid && generation == self.generation =>
            {
                self.revoke(RevokeReason::PeerExited, now)
            }
            _ => vec![],
        }
    }

    pub(super) fn matches_asid(&self, asid: u32) -> bool {
        self.console
            .as_ref()
            .is_some_and(|s| s.audit_session_id.is_none_or(|expected| expected == asid))
    }

    pub(super) fn at_login_window(&self) -> bool {
        self.console
            .as_ref()
            .is_some_and(ConsoleSession::is_login_window)
    }

    pub fn helper_error(&mut self, generation: u64, now: Instant) -> Vec<BrokerAction> {
        if generation == self.generation && self.at_login_window() {
            self.revoke(RevokeReason::Closed(CloseReason::HelperError), now)
        } else {
            vec![]
        }
    }

    pub fn admit(
        &mut self,
        peer: SocketAddr,
        now: Instant,
    ) -> Result<(Assignment, Vec<BrokerAction>), Reject> {
        let (role, bucket) = match self.state {
            State::LoginWindow { .. } => (PeerRole::PreloginWorker, AuthBucket::Prelogin),
            State::AuthorizedConsole { .. } => (PeerRole::AquaAgent, AuthBucket::Desktop),
            _ => return Err(Reject::Unavailable),
        };
        let key = guard_key(peer.ip());
        let pending = self.connections.values().filter(|c| c.deadline.is_some());
        if pending
            .clone()
            .filter(|c| guard_key(c.peer.ip()) == key)
            .count()
            >= PER_IP
        {
            return Err(Reject::Capacity);
        }
        // IDs increase in admission order. A rejected newcomer must never
        // displace anyone, and an authenticated session has no deadline.
        let victim = if pending.clone().count() >= MAX_PENDING {
            let stalled = pending
                .filter(|c| guard_key(c.peer.ip()) != key)
                .find(|c| c.deadline.is_some_and(|d| now >= d - PREAUTH + STALLED))
                .ok_or(Reject::Capacity)?;
            Some(stalled.assignment.conn_id)
        } else {
            None
        };
        let decision = self.guard(bucket).decide(now, peer.ip());
        if decision != Decision::Accept {
            return Err(Reject::Guard(decision));
        }
        let mut actions = Vec::new();
        if let Some(id) = victim {
            self.remove(id, &mut actions);
        }
        let assignment = Assignment {
            conn_id: self.next_id,
            generation: self.generation,
            role,
        };
        self.next_id += 1;
        self.connections.insert(
            assignment.conn_id,
            Connection {
                assignment,
                peer,
                bucket,
                deadline: Some(now + PREAUTH),
            },
        );
        Ok((assignment, actions))
    }

    fn assigned(&self, source: Assignment, conn_id: u64) -> Option<&Connection> {
        self.connections
            .get(&conn_id)
            .filter(|c| c.assignment == source && source.generation == self.generation)
    }

    pub fn verdict(
        &mut self,
        source: Assignment,
        conn_id: u64,
        outcome: VerdictOutcome,
        now: Instant,
    ) -> Vec<BrokerAction> {
        let Some(c) = self.assigned(source, conn_id) else {
            return vec![];
        };
        let Some(deadline) = c.deadline else {
            return vec![];
        };
        let (bucket, ip) = (c.bucket, c.peer.ip());
        let mut actions = vec![];
        if now >= deadline {
            self.remove(conn_id, &mut actions);
            return actions;
        }
        self.expire_handover(now);
        let outcome = match (&mut self.recent_handover, bucket, outcome) {
            (Some((operator, _, retries)), AuthBucket::Desktop, VerdictOutcome::Refused)
                if *operator == guard_key(ip) && *retries > 0 =>
            {
                *retries -= 1;
                VerdictOutcome::Neutral
            }
            _ => outcome,
        };
        if outcome != VerdictOutcome::Neutral {
            self.guard(bucket)
                .record_auth(now, ip, outcome == VerdictOutcome::Accepted);
        }
        if outcome == VerdictOutcome::Accepted {
            self.recent_handover = None;
            // Revoke the incumbent and all competing handshakes first.
            for id in self
                .connections
                .keys()
                .copied()
                .filter(|id| *id != conn_id)
                .collect::<Vec<_>>()
            {
                self.remove(id, &mut actions);
            }
            self.connections.get_mut(&conn_id).unwrap().deadline = None;
            if bucket == AuthBucket::Prelogin {
                actions.push(BrokerAction::GrantBridge { conn_id });
            }
        } else {
            self.remove(conn_id, &mut actions);
        }
        actions
    }

    pub fn session_closed(
        &mut self,
        source: Assignment,
        conn_id: u64,
        errored: bool,
        now: Instant,
    ) -> Vec<BrokerAction> {
        let Some(c) = self.assigned(source, conn_id) else {
            return vec![];
        };
        if c.deadline.is_none() {
            let (bucket, ip) = (c.bucket, c.peer.ip());
            let outcome = if errored {
                Outcome::ServerError
            } else {
                Outcome::Authenticated
            };
            self.guard(bucket).record_outcome(now, ip, outcome);
        }
        let mut actions = vec![];
        self.remove(conn_id, &mut actions);
        actions
    }

    /// Only a confirmed abnormal child exit before verdict incurs a strike.
    /// A transport error, timeout or broker-initiated kill is not a crash.
    pub fn worker_crashed(&mut self, source: Assignment, now: Instant) -> Vec<BrokerAction> {
        let id = source.conn_id;
        let Some(c) = self.assigned(source, id) else {
            return vec![];
        };
        if c.bucket != AuthBucket::Prelogin {
            return vec![];
        }
        if c.deadline.is_some_and(|deadline| now < deadline) {
            self.prelogin.record_auth(now, c.peer.ip(), false);
        }
        self.connections.remove(&id);
        vec![BrokerAction::ShutdownConn { conn_id: id }]
    }

    fn expire_handover(&mut self, now: Instant) {
        if self
            .recent_handover
            .is_some_and(|(_, start, _)| now.duration_since(start) >= Duration::from_secs(60))
        {
            self.recent_handover = None;
        }
    }

    pub fn tick(&mut self, now: Instant) -> Vec<BrokerAction> {
        self.expire_handover(now);
        if matches!(self.state,State::Transition{deadline,..} if now>=deadline) {
            return self.revoke(RevokeReason::Closed(CloseReason::TransitionExpired), now);
        }
        let expired = self
            .connections
            .iter()
            .filter_map(|(&id, c)| c.deadline.filter(|&d| now >= d).map(|_| id))
            .collect::<Vec<_>>();
        let mut actions = vec![];
        for id in expired {
            self.remove(id, &mut actions);
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::super::config::CONFIG;
    use super::*;
    use BrokerAction::*;
    use PeerRole::*;
    use VerdictOutcome::*;

    fn core(extra: &str) -> BrokerCore {
        BrokerCore::new(&PreloginConfig::parse(&format!("{CONFIG}{extra}")).unwrap())
    }
    fn snapshot(desktop: bool) -> ConsoleSnapshot {
        ConsoleSnapshot {
            on_console_sessions: vec![ConsoleSession {
                uid: Some(if desktop { 501 } else { 88 }),
                uuid: desktop.then(|| "12345678-1234-1234-1234-123456789abc".into()),
                login_done: desktop,
                audit_session_id: Some(100021),
            }],
        }
    }
    fn activate(b: &mut BrokerCore, desktop: bool, t: Instant) {
        b.console_changed(snapshot(desktop), t);
        let role = if desktop {
            AquaAgent
        } else {
            LoginWindowHelper
        };
        let actions = b.register(b.generation(), role, 42, 100021).unwrap();
        if desktop {
            assert!(actions.is_empty());
        } else {
            assert_eq!(actions, [SetSleepAssertion(true)]);
        }
    }
    fn peer() -> SocketAddr {
        "127.0.0.1:2345".parse().unwrap()
    }
    fn auth(b: &mut BrokerCore, t: Instant, v: VerdictOutcome) -> Assignment {
        let a = b.admit(peer(), t).unwrap().0;
        b.verdict(a, a.conn_id, v, t);
        a
    }
    fn locked(b: &mut BrokerCore, t: Instant) {
        assert!(matches!(
            b.admit(peer(), t),
            Err(Reject::Guard(Decision::RejectCooldown { .. }))
        ));
    }

    #[test]
    fn registration_requires_matching_console_audit_session_when_known() {
        for (desktop, role) in [(false, LoginWindowHelper), (true, AquaAgent)] {
            let mut b = core("");
            let mut console = snapshot(desktop);
            b.console_changed(console.clone(), Instant::now());
            assert!(b.register(b.generation(), role, 42, 100022).is_none());
            assert!(b.register(b.generation(), role, 42, 100021).is_some());
            console.on_console_sessions[0].audit_session_id = None;
            b.console_changed(console, Instant::now());
            assert!(b.register(b.generation(), role, 42, 100022).is_some());
        }
    }

    #[test]
    fn ipv6_prefix_shares_slots_and_handover() {
        let t = Instant::now();
        let mut b = core("GUARD_LOCKOUT_THRESHOLD=1");
        activate(&mut b, false, t);
        let addresses =
            ["[2001:db8::1]:1", "[2001:db8::2]:2", "[2001:db8::3]:3"].map(|p| p.parse().unwrap());
        let a = b.admit(addresses[0], t).unwrap().0;
        b.admit(addresses[1], t).unwrap();
        assert_eq!(b.admit(addresses[2], t), Err(Reject::Capacity));
        b.verdict(a, a.conn_id, Accepted, t);
        activate(&mut b, true, t);
        let a = b.admit(addresses[2], t).unwrap().0;
        b.verdict(a, a.conn_id, Refused, t);
        assert!(b.admit(addresses[1], t).is_ok());
    }

    #[test]
    fn only_guard_approved_newcomers_evict_oldest_stalled_other_prefix() {
        for desktop in [false, true] {
            let t = Instant::now();
            let mut b = core("GUARD_LOCKOUT_THRESHOLD=1");
            activate(&mut b, desktop, t);
            auth(&mut b, t, Refused);
            let first = "[2001:db8::1]:1".parse().unwrap();
            b.admit(first, t).unwrap();
            for p in ["10.0.0.2:1", "10.0.0.2:2", "10.0.0.3:1"] {
                b.admit(p.parse().unwrap(), t).unwrap();
            }
            assert_eq!(
                b.admit(first, t + STALLED - Duration::from_millis(1)),
                Err(Reject::Capacity)
            );
            assert!(matches!(
                b.admit(peer(), t + STALLED),
                Err(Reject::Guard(_))
            ));
            assert_eq!(
                b.admit("10.0.0.2:3".parse().unwrap(), t + STALLED),
                Err(Reject::Capacity)
            );
            let (_, actions) = b
                .admit("[2001:db8::2]:2".parse().unwrap(), t + STALLED)
                .unwrap();
            let mut expected = vec![ShutdownConn { conn_id: 3 }];
            if !desktop {
                expected.push(KillWorker { conn_id: 3 });
            }
            assert_eq!(actions, expected);
            assert_eq!(b.connections.len(), MAX_PENDING);
            assert!(b.connections.contains_key(&2));
        }
    }

    #[test]
    fn boot_registration_logout_and_stale_peers() {
        let t = Instant::now();
        let mut b = core("");
        assert_eq!(b.admit(peer(), t), Err(Reject::Unavailable));
        assert!(b.register(0, LoginWindowHelper, 42, 100021).is_none());
        b.console_changed(snapshot(false), t);
        assert!(matches!(b.state(), State::Transition { .. }));
        assert_eq!(b.admit(peer(), t), Err(Reject::Unavailable));
        assert!(b.register(1, AquaAgent, 42, 100021).is_none());
        assert!(b.register(1, PreloginWorker, 42, 100021).is_none());
        activate(&mut b, false, t);
        assert!(b.register(1, LoginWindowHelper, 43, 100021).is_none());
        let a = auth(&mut b, t, Accepted);
        let actions = b.console_changed(snapshot(true), t);
        assert_eq!(
            actions,
            [
                ShutdownConn { conn_id: 1 },
                KillWorker { conn_id: 1 },
                RevokeAll {
                    generation: 2,
                    reason: RevokeReason::ConsoleChanged
                },
                SetSleepAssertion(false)
            ]
        );
        assert!(matches!(b.state(), State::Transition { .. }));
        assert!(b.register(1, AquaAgent, 42, 100021).is_none());
        assert!(b.register(2, LoginWindowHelper, 42, 100021).is_none());
        activate(&mut b, true, t);
        assert!(b.peer_exited(1, 42, t).is_empty());
        assert!(b.session_closed(a, 1, true, t).is_empty());
        let desktop = b.admit(peer(), t).unwrap().0;
        assert_eq!(desktop.role, AquaAgent);
        assert!(b.verdict(desktop, 2, Accepted, t).is_empty());
        let actions = b.console_changed(snapshot(false), t);
        assert_eq!(
            actions,
            [
                ShutdownConn { conn_id: 2 },
                RevokeAll {
                    generation: 3,
                    reason: RevokeReason::ConsoleChanged
                }
            ]
        );
        assert!(matches!(b.state(), State::Transition { .. }));
        activate(&mut b, false, t);
        assert!(matches!(
            b.state(),
            State::LoginWindow { generation: 3, .. }
        ));
    }

    #[test]
    fn unauthorized_sign_in_and_fast_user_switching() {
        let t = Instant::now();
        for desktop in [false, true] {
            for (uid, uuid) in [
                (Some(502), Some("12345678-1234-1234-1234-123456789ABC")),
                (Some(501), Some("wrong")),
                (Some(501), None),
                (None, None),
            ] {
                let mut b = core("");
                activate(&mut b, desktop, t);
                auth(&mut b, t, Accepted);
                let mut other = snapshot(true);
                other.on_console_sessions[0].uid = uid;
                other.on_console_sessions[0].uuid = uuid.map(String::from);
                let actions = b.console_changed(other, t);
                assert!(actions.contains(&ShutdownConn { conn_id: 1 }));
                assert_eq!(actions.contains(&KillWorker { conn_id: 1 }), !desktop);
                assert_eq!(
                    b.state(),
                    State::Closed {
                        reason: CloseReason::UnauthorizedConsoleUser
                    }
                );
                assert!(b.register(b.generation(), AquaAgent, 42, 100021).is_none());
                assert_eq!(b.admit(peer(), t), Err(Reject::Unavailable));
            }
        }
    }

    #[test]
    fn ambiguous_and_changed_audit_sessions_revoke() {
        let t = Instant::now();
        let mut b = core("");
        let mut multiple = snapshot(true);
        multiple
            .on_console_sessions
            .extend(snapshot(false).on_console_sessions);
        let mut partial = snapshot(false);
        partial.on_console_sessions[0].uid = Some(501);
        for bad in [multiple, ConsoleSnapshot::default(), partial] {
            activate(&mut b, true, t);
            let a = b.admit(peer(), t).unwrap().0;
            assert!(b
                .console_changed(bad, t)
                .contains(&ShutdownConn { conn_id: a.conn_id }));
            assert_eq!(
                b.state(),
                State::Closed {
                    reason: CloseReason::AmbiguousConsole
                }
            );
        }
        activate(&mut b, true, t);
        let mut changed = snapshot(true);
        changed.on_console_sessions[0].audit_session_id = Some(100022);
        b.console_changed(changed, t);
        assert!(matches!(b.state(), State::Transition { .. }));
    }

    #[test]
    fn expiry_and_late_matching_hello() {
        let t = Instant::now();
        let mut b = core("");
        b.console_changed(snapshot(true), t);
        b.console_changed(snapshot(true), t + Duration::from_secs(14));
        b.tick(t + HANDOVER);
        assert_eq!(
            b.state(),
            State::Closed {
                reason: CloseReason::TransitionExpired
            }
        );
        assert!(b.register(1, AquaAgent, 42, 100021).is_none());
        activate(&mut b, true, t + HANDOVER);
        assert_eq!(
            b.state(),
            State::AuthorizedConsole {
                generation: 2,
                agent_pid: 42
            }
        );
        b.peer_exited(2, 42, t + HANDOVER);
        assert!(matches!(b.state(), State::Transition { generation: 3, .. }));
    }

    #[test]
    fn permissions_denied_before_helper_ready_closes_registration() {
        let t = Instant::now();
        let mut b = core("");
        b.console_changed(snapshot(false), t);
        b.helper_error(b.generation(), t);
        assert_eq!(
            b.state(),
            State::Closed {
                reason: CloseReason::HelperError
            }
        );
        assert_eq!(b.admit(peer(), t), Err(Reject::Unavailable));
    }

    #[test]
    fn helper_exit_and_error_revoke_without_strikes() {
        let t = Instant::now();
        let mut b = core("GUARD_LOCKOUT_THRESHOLD=1");
        activate(&mut b, false, t);
        let a = b.admit(peer(), t).unwrap().0;
        assert!(b.peer_exited(1, 43, t).is_empty());
        assert!(b.peer_exited(1, 42, t).contains(&KillWorker { conn_id: 1 }));
        assert!(b.worker_crashed(a, t).is_empty());
        activate(&mut b, false, t);
        auth(&mut b, t, Accepted);
        assert!(b.helper_error(2, t).contains(&SetSleepAssertion(false)));
        assert_eq!(
            b.state(),
            State::Closed {
                reason: CloseReason::HelperError
            }
        );
    }

    #[test]
    fn concurrency_deadlines_and_winner() {
        let t = Instant::now();
        let mut b = core("");
        activate(&mut b, false, t);
        let a = b.admit(peer(), t).unwrap().0;
        let z = b.admit("127.0.0.1:2".parse().unwrap(), t).unwrap().0;
        assert_eq!(
            b.admit("[::ffff:127.0.0.1]:3".parse().unwrap(), t),
            Err(Reject::Capacity)
        );
        for p in ["10.0.0.2:2", "10.0.0.3:3"] {
            b.admit(p.parse().unwrap(), t).unwrap();
        }
        assert_eq!(
            b.admit("10.0.0.4:4".parse().unwrap(), t),
            Err(Reject::Capacity)
        );
        assert!(b.tick(t + PREAUTH - Duration::from_millis(1)).is_empty());
        let actions = b.verdict(z, 2, Accepted, t);
        assert_eq!(actions.last(), Some(&GrantBridge { conn_id: 2 }));
        assert_eq!(actions.len(), 7);
        assert!(b.verdict(a, 1, Accepted, t).is_empty());
        assert!(b.verdict(z, 2, Accepted, t).is_empty());
        assert!(b.tick(t + PREAUTH).is_empty());
        b.session_closed(z, 2, false, t + PREAUTH);
        let a = b.admit(peer(), t + PREAUTH).unwrap().0;
        b.admit(peer(), t + PREAUTH).unwrap();
        assert_eq!(
            b.verdict(a, 5, Accepted, t + PREAUTH * 2),
            [ShutdownConn { conn_id: 5 }, KillWorker { conn_id: 5 }]
        );
        assert_eq!(
            b.tick(t + PREAUTH * 2),
            [ShutdownConn { conn_id: 6 }, KillWorker { conn_id: 6 }]
        );
    }

    #[test]
    fn only_authenticated_takeover_evicts_the_incumbent() {
        for desktop in [false, true] {
            let t = Instant::now();
            let mut b = core("GUARD_LOCKOUT_THRESHOLD=1");
            activate(&mut b, desktop, t);
            let incumbent = auth(&mut b, t, Accepted);
            let wrong = b.admit("10.0.0.1:1".parse().unwrap(), t).unwrap().0;
            let actions = b.verdict(wrong, 2, Refused, t);
            assert_eq!(actions[0], ShutdownConn { conn_id: 2 });
            assert_eq!(actions.len(), if desktop { 1 } else { 2 });
            assert!(matches!(
                b.admit("10.0.0.1:2".parse().unwrap(), t),
                Err(Reject::Guard(_))
            ));
            assert!(b.connections[&incumbent.conn_id].deadline.is_none());
            let winner = b.admit("127.0.0.1:3".parse().unwrap(), t).unwrap().0;
            let other = b.admit("127.0.0.1:4".parse().unwrap(), t).unwrap().0;
            let actions = b.verdict(winner, 3, Accepted, t);
            let mut expected = vec![];
            for id in [1, 4] {
                expected.push(ShutdownConn { conn_id: id });
                if !desktop {
                    expected.push(KillWorker { conn_id: id });
                }
            }
            if !desktop {
                expected.push(GrantBridge { conn_id: 3 });
            }
            assert_eq!(actions, expected);
            assert!(b.verdict(other, 4, Accepted, t).is_empty());
            assert_eq!(b.connections.len(), 1);
            assert!(b.connections[&3].deadline.is_none());
        }
    }

    #[test]
    fn cached_password_grace_is_limited_to_operator_time_and_count() {
        let t = Instant::now();
        for scenario in ["count", "expiry", "success"] {
            let mut b = core("GUARD_LOCKOUT_THRESHOLD=1");
            activate(&mut b, false, t);
            auth(&mut b, t, Accepted);
            activate(&mut b, true, t);
            let other = "10.0.0.1:2".parse().unwrap();
            let bad = b.admit(other, t).unwrap().0;
            b.verdict(bad, bad.conn_id, Refused, t);
            assert!(matches!(b.admit(other, t), Err(Reject::Guard(_))));
            let now = match scenario {
                "count" => {
                    for _ in 0..3 {
                        let a = b
                            .admit("[::ffff:127.0.0.1]:4".parse().unwrap(), t)
                            .unwrap()
                            .0;
                        b.verdict(a, a.conn_id, Refused, t);
                    }
                    t
                }
                "success" => {
                    auth(&mut b, t, Accepted);
                    t
                }
                _ => t + Duration::from_secs(60),
            };
            auth(&mut b, now, Refused);
            locked(&mut b, now);
        }
    }

    #[test]
    fn attribution_and_single_verdict() {
        let t = Instant::now();
        let mut b = core("GUARD_LOCKOUT_THRESHOLD=1");
        activate(&mut b, false, t);
        let a = b.admit(peer(), t).unwrap().0;
        let z = b.admit("10.0.0.2:3".parse().unwrap(), t).unwrap().0;
        for invalid in [
            Assignment {
                role: AquaAgent,
                ..a
            },
            Assignment { generation: 0, ..a },
            z,
        ] {
            assert!(b.verdict(invalid, 1, Accepted, t).is_empty());
            assert!(b.session_closed(invalid, 1, false, t).is_empty());
        }
        b.verdict(a, 1, Refused, t);
        assert!(b.verdict(a, 1, Accepted, t).is_empty());
        locked(&mut b, t);
        assert_eq!(b.verdict(z, 2, Accepted, t), [GrantBridge { conn_id: 2 }]);
    }

    #[test]
    fn independent_loopback_lockouts_survive_handover() {
        let t = Instant::now();
        for desktop in [true, false] {
            let mut b = core("GUARD_LOCKOUT_THRESHOLD=1");
            activate(&mut b, desktop, t);
            auth(&mut b, t, Refused);
            locked(&mut b, t);
            activate(&mut b, !desktop, t);
            let a = auth(&mut b, t, Accepted);
            b.session_closed(a, a.conn_id, true, t);
            activate(&mut b, desktop, t);
            locked(&mut b, t);
            assert!(b.admit(peer(), t + Duration::from_secs(30)).is_ok());
        }
    }

    #[test]
    fn neutral_and_aborts_preserve_strikes_and_rate() {
        let t = Instant::now();
        let mut b = core("GUARD_LOCKOUT_THRESHOLD=2\nGUARD_RATE_MAX=4");
        activate(&mut b, false, t);
        auth(&mut b, t, Refused);
        auth(&mut b, t, Neutral);
        for errored in [true, false] {
            let a = b.admit(peer(), t).unwrap().0;
            b.session_closed(a, a.conn_id, errored, t);
        }
        assert_eq!(
            b.admit(peer(), t),
            Err(Reject::Guard(Decision::RejectRateLimit {
                window_attempts: 4
            }))
        );
        let later = t + Duration::from_secs(61);
        auth(&mut b, later, Refused);
        locked(&mut b, later);
    }

    #[test]
    fn only_in_flight_crash_strikes_once() {
        let t = Instant::now();
        let mut b = core("GUARD_LOCKOUT_THRESHOLD=2");
        activate(&mut b, false, t);
        let a = auth(&mut b, t, Accepted);
        b.worker_crashed(a, t);
        let z = b.admit(peer(), t).unwrap().0;
        assert_eq!(b.worker_crashed(z, t), [ShutdownConn { conn_id: 2 }]);
        assert!(b.worker_crashed(z, t).is_empty());
        auth(&mut b, t, Refused);
        locked(&mut b, t);
    }
}
