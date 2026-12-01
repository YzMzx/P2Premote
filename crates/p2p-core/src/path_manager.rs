use p2p_proto::crypto::{SessionId, SessionKey};
use p2p_proto::priority::{Candidate, PathPriority};
use p2p_proto::relay::RelayRole;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, Notify};
use tracing::{debug, info};

/// Concrete underlying transport route for a candidate path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathRoute {
    /// Direct UDP (P0 LAN, P1 Public IPv6, P2 Public IPv4, P3 UDP NAT Punch).
    DirectUdp { remote: SocketAddr },
    /// Self-developed UDP Relay (P4).
    UdpRelay { relay_addr: SocketAddr },
    /// Self-developed TCP/TLS Relay (P5).
    TcpTlsRelay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathState {
    Probing,
    Verified,
    Active,
    Dead,
}

#[derive(Debug, Clone)]
pub struct PathSnapshot {
    pub path_id: u32,
    pub priority: PathPriority,
    pub route: PathRoute,
    pub state: PathState,
    pub rtt_ms: Option<f64>,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

#[derive(Debug, Clone)]
pub enum PathEvent {
    Verified {
        session_id: SessionId,
        path_id: u32,
        priority: PathPriority,
        route: PathRoute,
        rtt_ms: f64,
    },
    Switched {
        session_id: SessionId,
        from: Option<(PathPriority, PathRoute)>,
        to: (PathPriority, PathRoute),
        rtt_ms: Option<f64>,
    },
    Degraded {
        session_id: SessionId,
        path_id: u32,
        priority: PathPriority,
        route: PathRoute,
    },
}

#[derive(Debug, Clone)]
pub struct RelayRuntime {
    pub role: RelayRole,
    pub auth_tag: [u8; 16],
    pub expires_unix_sec: u64,
    pub relay_udp_addr: Option<SocketAddr>,
    pub relay_tcp_addr: Option<SocketAddr>,
    pub udp_bound: bool,
    pub tcp_bound: bool,
    pub tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
}

pub struct PathEntry {
    pub path_id: u32,
    pub priority: PathPriority,
    pub route: PathRoute,
    pub state: PathState,
    pub rtt_ewma_ms: Option<f64>,
    /// Elapsed ms since session `created_at` of last TX (`u64::MAX` = never).
    pub last_tx_ms: AtomicU64,
    /// Elapsed ms since session `created_at` of last RX (`u64::MAX` = never).
    pub last_rx_ms: AtomicU64,
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    /// Pending ping nonces -> send time (for exact RTT measurement).
    pub pending_pings: HashMap<u64, Instant>,
}

impl PathEntry {
    pub fn new(path_id: u32, priority: PathPriority, route: PathRoute) -> Self {
        Self {
            path_id,
            priority,
            route,
            state: PathState::Probing,
            rtt_ewma_ms: None,
            last_tx_ms: AtomicU64::new(u64::MAX),
            last_rx_ms: AtomicU64::new(u64::MAX),
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            pending_pings: HashMap::new(),
        }
    }

    pub fn snapshot(&self) -> PathSnapshot {
        PathSnapshot {
            path_id: self.path_id,
            priority: self.priority,
            route: self.route,
            state: self.state,
            rtt_ms: self.rtt_ewma_ms,
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
        }
    }

    pub fn is_healthy(&self) -> bool {
        matches!(self.state, PathState::Verified | PathState::Active)
    }
}

pub struct SessionRouting {
    pub session_id: SessionId,
    pub session_key: SessionKey,
    pub virtual_addr: SocketAddr,
    pub relay: RelayRuntime,
    pub paths: Vec<PathEntry>,
    pub next_path_id: u32,
    pub active_path_id: Option<u32>,
    /// Fallback route if QUIC responder replies before active_path_id is elected.
    pub last_rx_route: Option<PathRoute>,
    pub ready_notify: Arc<Notify>,
    pub direct_ready_notify: Arc<Notify>,
    pub event_tx: broadcast::Sender<PathEvent>,
    pub created_at: Instant,
    /// Predictive port-spray targets around peer's reflexive IP:port (for sequential symmetric NATs).
    pub predictive_targets: Vec<SocketAddr>,
    /// Pending predictive ping nonces -> send timestamp for accurate RTT upon hit.
    pub predictive_pings: HashMap<u64, Instant>,
}

impl SessionRouting {
    pub fn add_or_get_path(&mut self, priority: PathPriority, route: PathRoute) -> u32 {
        if let Some(existing) = self.paths.iter_mut().find(|p| p.route == route) {
            // Upgrade priority label if a higher priority was discovered for the same endpoint.
            if priority.is_higher_than(existing.priority) {
                existing.priority = priority;
            }
            return existing.path_id;
        }
        let id = self.next_path_id;
        self.next_path_id += 1;
        self.paths.push(PathEntry::new(id, priority, route));
        id
    }

    pub fn active_path(&self) -> Option<&PathEntry> {
        let id = self.active_path_id?;
        self.paths.iter().find(|p| p.path_id == id)
    }

    pub fn outbound_route(&self) -> Option<PathRoute> {
        if let Some(active) = self.active_path() {
            if active.is_healthy() {
                return Some(active.route);
            }
        }
        if let Some(best) = self.pick_best_healthy() {
            return Some(best.route);
        }
        self.last_rx_route
    }

    fn pick_best_healthy(&self) -> Option<&PathEntry> {
        self.paths
            .iter()
            .filter(|p| p.is_healthy())
            .min_by(|a, b| {
                a.priority.cmp(&b.priority).then_with(|| {
                    let ra = a.rtt_ewma_ms.unwrap_or(10_000.0);
                    let rb = b.rtt_ewma_ms.unwrap_or(10_000.0);
                    ra.total_cmp(&rb)
                })
            })
    }

    /// Re-evaluates the best healthy path according to P0..P5 strict priority + RTT hysteresis.
    /// Returns `Some(PathEvent::Switched)` if the active path changed.
    pub fn reevaluate_active(&mut self) -> Option<PathEvent> {
        const SAME_TIER_HYSTERESIS_MS: f64 = 15.0;

        let current_id = self.active_path_id;
        let current_info = current_id.and_then(|id| {
            self.paths
                .iter()
                .find(|p| p.path_id == id && p.is_healthy())
                .map(|p| (p.path_id, p.priority, p.route, p.rtt_ewma_ms))
        });

        let candidate = self
            .pick_best_healthy()
            .map(|p| (p.path_id, p.priority, p.route, p.rtt_ewma_ms));

        let Some((best_id, best_prio, best_route, best_rtt)) = candidate else {
            self.active_path_id = None;
            return None;
        };

        let should_switch = match current_info {
            None => true,
            Some((cur_id, _, _, _)) if cur_id == best_id => false,
            Some((_, cur_prio, _, cur_rtt)) => {
                if best_prio.is_higher_than(cur_prio) {
                    // Strictly higher priority tier (e.g. P4 -> P3 or P3 -> P0): always promote immediately!
                    true
                } else if best_prio == cur_prio {
                    // Same tier: require RTT improvement beyond hysteresis to avoid flapping.
                    match (cur_rtt, best_rtt) {
                        (Some(c), Some(b)) => b + SAME_TIER_HYSTERESIS_MS < c,
                        (None, Some(_)) => true,
                        _ => false,
                    }
                } else {
                    false
                }
            }
        };

        if !should_switch {
            return None;
        }

        let prev = current_id.and_then(|id| {
            self.paths
                .iter()
                .find(|p| p.path_id == id)
                .map(|p| (p.priority, p.route))
        });

        for p in &mut self.paths {
            if p.path_id == best_id {
                p.state = PathState::Active;
            } else if p.state == PathState::Active {
                p.state = PathState::Verified;
            }
        }
        self.active_path_id = Some(best_id);

        info!(
            session = ?self.session_id,
            from = ?prev,
            to = ?(best_prio, best_route),
            rtt_ms = ?best_rtt,
            "active path switched"
        );

        let evt = PathEvent::Switched {
            session_id: self.session_id,
            from: prev,
            to: (best_prio, best_route),
            rtt_ms: best_rtt,
        };
        let _ = self.event_tx.send(evt.clone());
        self.ready_notify.notify_waiters();
        if best_prio.is_direct() {
            self.direct_ready_notify.notify_waiters();
        }
        Some(evt)
    }
}

/// Thread-safe registry of all active P2P sessions and their candidate path tables.
pub struct PathManager {
    sessions: RwLock<HashMap<SessionId, SessionRouting>>,
    virtual_to_session: RwLock<HashMap<SocketAddr, SessionId>>,
    remote_udp_to_session: RwLock<HashMap<SocketAddr, SessionId>>,
    next_virtual_port: AtomicU16,
    pub path_timeout: Duration,
}

impl PathManager {
    pub fn new(path_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            sessions: RwLock::new(HashMap::new()),
            virtual_to_session: RwLock::new(HashMap::new()),
            remote_udp_to_session: RwLock::new(HashMap::new()),
            next_virtual_port: AtomicU16::new(20_000),
            path_timeout,
        })
    }

    pub fn register_session(
        &self,
        session_id: SessionId,
        session_key: SessionKey,
        peer_candidates: &[Candidate],
        local_candidates: &[Candidate],
        relay: RelayRuntime,
    ) -> (SocketAddr, Arc<Notify>, Arc<Notify>, broadcast::Sender<PathEvent>) {
        let port = self.next_virtual_port.fetch_add(1, Ordering::Relaxed);
        let virtual_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), port);
        let ready_notify = Arc::new(Notify::new());
        let direct_ready_notify = Arc::new(Notify::new());
        let (event_tx, _) = broadcast::channel(64);

        let mut routing = SessionRouting {
            session_id,
            session_key,
            virtual_addr,
            relay: relay.clone(),
            paths: Vec::new(),
            next_path_id: 1,
            active_path_id: None,
            last_rx_route: None,
            ready_notify: Arc::clone(&ready_notify),
            direct_ready_notify: Arc::clone(&direct_ready_notify),
            event_tx: event_tx.clone(),
            created_at: Instant::now(),
            predictive_targets: Vec::new(),
            predictive_pings: HashMap::new(),
        };

        let mut remote_map = self.remote_udp_to_session.write();
        let mut excluded_from_predictive = std::collections::HashSet::new();
        for lc in local_candidates {
            excluded_from_predictive.insert(lc.addr);
        }
        for cand in peer_candidates {
            if cand.priority.is_direct() {
                routing.add_or_get_path(cand.priority, PathRoute::DirectUdp { remote: cand.addr });
                remote_map.insert(cand.addr, session_id);
                excluded_from_predictive.insert(cand.addr);
            }
        }
        // Build multi-port predictive spray targets (±1..±16) around peer's public/reflexive IPv4 candidates
        // to punch through sequential-port symmetric NATs.
        const PREDICTIVE_PORT_RADIUS: i32 = 16;
        for cand in peer_candidates {
            if matches!(
                cand.priority,
                PathPriority::UdpNatPunch | PathPriority::PublicIpv4Direct
            ) && cand.addr.is_ipv4()
            {
                let base_port = cand.addr.port() as i32;
                let ip = cand.addr.ip();
                for delta in 1..=PREDICTIVE_PORT_RADIUS {
                    for candidate_port in [base_port + delta, base_port - delta] {
                        if (1024..=65535).contains(&candidate_port) {
                            let target = SocketAddr::new(ip, candidate_port as u16);
                            if excluded_from_predictive.insert(target) {
                                routing.predictive_targets.push(target);
                            }
                        }
                    }
                }
            }
        }
        drop(remote_map);

        if let Some(udp_relay) = relay.relay_udp_addr {
            routing.add_or_get_path(
                PathPriority::UdpRelay,
                PathRoute::UdpRelay {
                    relay_addr: udp_relay,
                },
            );
        }
        if relay.relay_tcp_addr.is_some() {
            routing.add_or_get_path(PathPriority::TcpTlsRelay, PathRoute::TcpTlsRelay);
        }

        self.virtual_to_session
            .write()
            .insert(virtual_addr, session_id);
        self.sessions.write().insert(session_id, routing);

        (virtual_addr, ready_notify, direct_ready_notify, event_tx)
    }

    pub fn unregister_session(&self, session_id: SessionId) {
        if let Some(routing) = self.sessions.write().remove(&session_id) {
            self.virtual_to_session
                .write()
                .remove(&routing.virtual_addr);
            let mut rmap = self.remote_udp_to_session.write();
            rmap.retain(|_, sid| *sid != session_id);
        }
    }

    pub fn add_trickle_candidate(&self, session_id: SessionId, cand: Candidate) {
        if !cand.priority.is_direct() {
            return;
        }
        if let Some(sess) = self.sessions.write().get_mut(&session_id) {
            sess.add_or_get_path(cand.priority, PathRoute::DirectUdp { remote: cand.addr });
            self.remote_udp_to_session
                .write()
                .insert(cand.addr, session_id);
        }
    }

    pub fn session_key(&self, session_id: SessionId) -> Option<SessionKey> {
        self.sessions.read().get(&session_id).map(|s| s.session_key)
    }

    pub fn virtual_addr_for_session(&self, session_id: SessionId) -> Option<SocketAddr> {
        self.sessions
            .read()
            .get(&session_id)
            .map(|s| s.virtual_addr)
    }

    pub fn lookup_session_by_remote_udp(&self, remote: SocketAddr) -> Option<(SessionId, SocketAddr)> {
        let sid = *self.remote_udp_to_session.read().get(&remote)?;
        let vaddr = self.sessions.read().get(&sid)?.virtual_addr;
        Some((sid, vaddr))
    }

    /// Resolve outbound QUIC send target from the peer's virtual address using a shared read lock.
    /// Avoids cloning `RelayRuntime` on direct UDP (P0..P3) paths for minimal per-packet overhead.
    pub fn resolve_outbound(
        &self,
        virtual_addr: SocketAddr,
    ) -> Option<(SessionId, PathRoute, Option<RelayRuntime>)> {
        let sid = *self.virtual_to_session.read().get(&virtual_addr)?;
        let sessions = self.sessions.read();
        let sess = sessions.get(&sid)?;
        let route = sess.outbound_route()?;
        if let Some(p) = sess.paths.iter().find(|p| p.route == route) {
            p.tx_packets.fetch_add(1, Ordering::Relaxed);
            p.last_tx_ms.store(
                sess.created_at.elapsed().as_millis() as u64,
                Ordering::Relaxed,
            );
        }
        let relay = match route {
            PathRoute::DirectUdp { .. } => None,
            PathRoute::UdpRelay { .. } | PathRoute::TcpTlsRelay => Some(sess.relay.clone()),
        };
        Some((sid, route, relay))
    }

    pub fn mark_udp_relay_bound(&self, session_id: SessionId) {
        if let Some(sess) = self.sessions.write().get_mut(&session_id) {
            sess.relay.udp_bound = true;
        }
    }

    pub fn attach_tcp_relay(&self, session_id: SessionId, tx: mpsc::Sender<Vec<u8>>) {
        if let Some(sess) = self.sessions.write().get_mut(&session_id) {
            sess.relay.tcp_bound = true;
            sess.relay.tcp_tx = Some(tx);
        }
    }

    pub fn detach_tcp_relay(&self, session_id: SessionId) {
        if let Some(sess) = self.sessions.write().get_mut(&session_id) {
            sess.relay.tcp_bound = false;
            sess.relay.tcp_tx = None;
            if let Some(p) = sess
                .paths
                .iter_mut()
                .find(|p| p.route == PathRoute::TcpTlsRelay)
            {
                p.state = PathState::Dead;
            }
            sess.reevaluate_active();
        }
    }

    /// Returns the next round-robin batch of predictive symmetric-NAT punch targets.
    /// Returns empty once any direct path (P0..P3) is already verified.
    pub fn predictive_batch(
        &self,
        session_id: SessionId,
        cursor: usize,
        batch_size: usize,
    ) -> Vec<SocketAddr> {
        let sessions = self.sessions.read();
        let Some(sess) = sessions.get(&session_id) else {
            return Vec::new();
        };
        if sess.paths.iter().any(|p| p.is_healthy() && p.priority.is_direct()) {
            return Vec::new();
        }
        let len = sess.predictive_targets.len();
        if len == 0 || batch_size == 0 {
            return Vec::new();
        }
        let count = batch_size.min(len);
        (0..count)
            .map(|i| sess.predictive_targets[(cursor + i) % len])
            .collect()
    }

    /// Records a sent predictive PunchPing nonce so RTT can be computed on hit.
    pub fn record_predictive_ping(&self, session_id: SessionId, nonce: u64) {
        if let Some(sess) = self.sessions.write().get_mut(&session_id) {
            let now = Instant::now();
            sess.predictive_pings.insert(nonce, now);
            if sess.predictive_pings.len() > 128 {
                sess.predictive_pings
                    .retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(5));
            }
        }
    }

    /// Record a sent PunchPing on a path so RTT can be computed when PunchPong returns.
    pub fn record_ping_sent(&self, session_id: SessionId, path_id: u32, nonce: u64) {
        if let Some(sess) = self.sessions.write().get_mut(&session_id) {
            let now = Instant::now();
            let now_ms = now.saturating_duration_since(sess.created_at).as_millis() as u64;
            if let Some(p) = sess.paths.iter_mut().find(|p| p.path_id == path_id) {
                p.last_tx_ms.store(now_ms, Ordering::Relaxed);
                p.tx_packets.fetch_add(1, Ordering::Relaxed);
                p.pending_pings.insert(nonce, now);
                if p.pending_pings.len() > 32 {
                    p.pending_pings
                        .retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(5));
                }
            }
        }
    }

    /// Handle an authenticated incoming PunchPing (including peer-reflexive candidate discovery).
    pub fn on_punch_ping(
        &self,
        session_id: SessionId,
        route: PathRoute,
        sender_priority: PathPriority,
    ) {
        if let PathRoute::DirectUdp { remote } = route {
            self.remote_udp_to_session
                .write()
                .insert(remote, session_id);
        }
        let mut sessions = self.sessions.write();
        let Some(sess) = sessions.get_mut(&session_id) else {
            return;
        };
        let eff_prio = match route {
            PathRoute::DirectUdp { .. } => {
                if sender_priority.is_direct() {
                    sender_priority
                } else {
                    PathPriority::UdpNatPunch
                }
            }
            PathRoute::UdpRelay { .. } => PathPriority::UdpRelay,
            PathRoute::TcpTlsRelay => PathPriority::TcpTlsRelay,
        };
        let pid = sess.add_or_get_path(eff_prio, route);
        let now_ms = sess.created_at.elapsed().as_millis() as u64;
        sess.last_rx_route = Some(route);
        if let Some(p) = sess.paths.iter_mut().find(|p| p.path_id == pid) {
            p.last_rx_ms.store(now_ms, Ordering::Relaxed);
            p.rx_packets.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Handle an authenticated incoming PunchPong: verify path, update EWMA RTT, and re-elect active path.
    pub fn on_punch_pong(&self, session_id: SessionId, route: PathRoute, nonce: u64) {
        if let PathRoute::DirectUdp { remote } = route {
            self.remote_udp_to_session
                .write()
                .insert(remote, session_id);
        }
        let mut sessions = self.sessions.write();
        let Some(sess) = sessions.get_mut(&session_id) else {
            return;
        };
        let now = Instant::now();
        sess.last_rx_route = Some(route);

        let pred_sent = sess.predictive_pings.remove(&nonce);
        let pid = if let Some(p) = sess.paths.iter().find(|p| p.route == route) {
            p.path_id
        } else if let PathRoute::DirectUdp { remote } = route {
            // Dynamic promotion of a predictive multi-port NAT punch hit!
            info!(session = ?session_id, %remote, "predictive multi-port NAT punch hit!");
            sess.add_or_get_path(PathPriority::UdpNatPunch, route)
        } else {
            return;
        };

        let now_ms = now.saturating_duration_since(sess.created_at).as_millis() as u64;
        let Some(p) = sess.paths.iter_mut().find(|p| p.path_id == pid) else {
            return;
        };

        p.last_rx_ms.store(now_ms, Ordering::Relaxed);
        p.rx_packets.fetch_add(1, Ordering::Relaxed);

        let rtt_ms = p
            .pending_pings
            .remove(&nonce)
            .or(pred_sent)
            .map(|sent| now.duration_since(sent).as_secs_f64() * 1000.0)
            .unwrap_or(1.0);

        p.rtt_ewma_ms = Some(match p.rtt_ewma_ms {
            Some(prev) => prev * 0.75 + rtt_ms * 0.25,
            None => rtt_ms,
        });

        let was_verified = p.is_healthy();
        if !was_verified {
            p.state = PathState::Verified;
            debug!(
                session = ?session_id,
                path_id = p.path_id,
                priority = %p.priority,
                route = ?p.route,
                rtt_ms,
                "path verified"
            );
            let _ = sess.event_tx.send(PathEvent::Verified {
                session_id,
                path_id: p.path_id,
                priority: p.priority,
                route: p.route,
                rtt_ms,
            });
        }

        let is_direct = p.priority.is_direct();
        sess.reevaluate_active();
        sess.ready_notify.notify_waiters();
        if is_direct {
            sess.direct_ready_notify.notify_waiters();
        }
    }

    /// Touch liveness when an actual QUIC packet arrives over a route (read-lock hot path).
    pub fn on_quic_rx(&self, session_id: SessionId, route: PathRoute) {
        let needs_fallback_update = {
            let sessions = self.sessions.read();
            let Some(sess) = sessions.get(&session_id) else {
                return;
            };
            let now_ms = sess.created_at.elapsed().as_millis() as u64;
            if let Some(p) = sess.paths.iter().find(|p| p.route == route) {
                p.last_rx_ms.store(now_ms, Ordering::Relaxed);
                p.rx_packets.fetch_add(1, Ordering::Relaxed);
            }
            sess.active_path_id.is_none() && sess.last_rx_route != Some(route)
        };
        if needs_fallback_update {
            if let Some(sess) = self.sessions.write().get_mut(&session_id) {
                sess.last_rx_route = Some(route);
            }
        }
    }

    /// Periodically detect dead paths (no RX for `path_timeout`) and fail over seamlessly.
    pub fn check_timeouts(&self, session_id: SessionId) {
        let mut sessions = self.sessions.write();
        let Some(sess) = sessions.get_mut(&session_id) else {
            return;
        };
        let now_ms = sess.created_at.elapsed().as_millis() as u64;
        let timeout_ms = self.path_timeout.as_millis() as u64;
        let mut degraded_any = false;
        let mut degraded_events = Vec::new();

        for p in &mut sess.paths {
            if p.is_healthy() {
                let last_rx_ms = p.last_rx_ms.load(Ordering::Relaxed);
                if last_rx_ms != u64::MAX && now_ms.saturating_sub(last_rx_ms) > timeout_ms {
                    p.state = PathState::Dead;
                    degraded_any = true;
                    degraded_events.push(PathEvent::Degraded {
                        session_id,
                        path_id: p.path_id,
                        priority: p.priority,
                        route: p.route,
                    });
                }
            }
        }

        for evt in degraded_events {
            let _ = sess.event_tx.send(evt);
        }
        if degraded_any {
            sess.reevaluate_active();
        }
    }

    pub fn paths_for_probe(
        &self,
        session_id: SessionId,
    ) -> Option<(SessionKey, RelayRuntime, Vec<(u32, PathPriority, PathRoute, PathState)>)> {
        let sessions = self.sessions.read();
        let sess = sessions.get(&session_id)?;
        let items = sess
            .paths
            .iter()
            .map(|p| (p.path_id, p.priority, p.route, p.state))
            .collect();
        Some((sess.session_key, sess.relay.clone(), items))
    }

    pub fn active_path_snapshot(&self, session_id: SessionId) -> Option<PathSnapshot> {
        let sessions = self.sessions.read();
        let sess = sessions.get(&session_id)?;
        sess.active_path().map(PathEntry::snapshot)
    }

    pub fn all_path_snapshots(&self, session_id: SessionId) -> Vec<PathSnapshot> {
        let sessions = self.sessions.read();
        sessions
            .get(&session_id)
            .map(|s| s.paths.iter().map(PathEntry::snapshot).collect())
            .unwrap_or_default()
    }

    pub fn has_verified_direct(&self, session_id: SessionId) -> bool {
        self.sessions
            .read()
            .get(&session_id)
            .map(|s| s.paths.iter().any(|p| p.priority.is_direct() && p.is_healthy()))
            .unwrap_or(false)
    }

    pub fn has_any_verified(&self, session_id: SessionId) -> bool {
        self.sessions
            .read()
            .get(&session_id)
            .map(|s| s.paths.iter().any(|p| p.is_healthy()))
            .unwrap_or(false)
    }
}
