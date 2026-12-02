use crate::candidates::{classify_reflexive_candidate, peers_share_public_ipv4};
use arc_swap::{ArcSwap, Guard};
use p2p_proto::crypto::{SessionId, SessionKey};
use p2p_proto::priority::{Candidate, NatMappingKind, PathPriority};
use p2p_proto::relay::RelayRole;
use parking_lot::RwLock;
use quinn::congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;
use rustc_hash::FxHashMap;
use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, Notify};
use tracing::{debug, info};

/// Base virtual port for O(1) array-indexed outbound hot-path lookup.
pub const VIRTUAL_PORT_BASE: u16 = 20_000;

/// Compute the virtual peer SocketAddr for a given session port and migration epoch.
///
/// Epoch 0 uses `198.18.0.2:<port>`; each cross-tier / RTT-jump migration advances the IPv4
/// octets (`198.18.1.2`, `198.18.1.3`, ...) while keeping `port` unchanged. Changing the IP
/// (not just port) causes Quinn Server's native `migrate()` to allocate a fresh `PathData`
/// — resetting BBR `cwnd`/`min_rtt`, SRTT/PTO, and restarting PMTUD cleanly.
#[inline]
pub fn virtual_addr_for_epoch(port: u16, epoch: u64) -> SocketAddr {
    if epoch == 0 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), port)
    } else {
        let e = epoch - 1;
        let third = 1u8.wrapping_add(((e / 250) % 250) as u8);
        let fourth = 2u8.wrapping_add((e % 250) as u8);
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, third, fourth)), port)
    }
}

/// Shared lock-free per-path packet & coarse-timestamp counters.
pub struct HotPathStats {
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    /// Coarse ms since `PathManager::clock_start` (`u64::MAX` = never).
    pub last_tx_ms: AtomicU64,
    /// Coarse ms since `PathManager::clock_start` (`u64::MAX` = never).
    pub last_rx_ms: AtomicU64,
}

impl HotPathStats {
    pub fn new() -> Self {
        Self {
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            last_tx_ms: AtomicU64::new(u64::MAX),
            last_rx_ms: AtomicU64::new(u64::MAX),
        }
    }

    #[inline]
    pub fn record_tx(&self, coarse_now_ms: u64) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.last_tx_ms.store(coarse_now_ms, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_rx(&self, coarse_now_ms: u64) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.last_rx_ms.store(coarse_now_ms, Ordering::Relaxed);
    }
}

impl Default for HotPathStats {
    fn default() -> Self {
        Self::new()
    }
}

/// Compact `Copy` relay auth metadata stored inline in `HotRouteTable` (zero `RelayRuntime::clone()`).
#[derive(Debug, Clone, Copy)]
pub struct HotRelayMeta {
    pub role: RelayRole,
    pub auth_tag: [u8; 16],
    pub expires_unix_sec: u64,
}

/// Lock-free outbound routing record indexed directly by virtual port.
#[derive(Clone)]
pub struct HotOutboundEntry {
    pub session_id: SessionId,
    pub route: PathRoute,
    pub relay_meta: HotRelayMeta,
    pub tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
    pub stats: Option<Arc<HotPathStats>>,
}

impl HotOutboundEntry {
    #[inline]
    pub fn record_tx(&self, coarse_now_ms: u64) {
        if let Some(ref s) = self.stats {
            s.record_tx(coarse_now_ms);
        }
    }
}

/// Lock-free inbound direct UDP routing record.
#[derive(Clone)]
pub struct HotInboundDirect {
    pub session_id: SessionId,
    pub rx_virtual_addr: SocketAddr,
    pub stats: Arc<HotPathStats>,
    pub needs_fallback_route: bool,
}

/// Lock-free inbound relayed (P4 UDP / P5 TCP) routing record.
#[derive(Clone)]
pub struct HotInboundRelay {
    pub rx_virtual_addr: SocketAddr,
    pub udp_relay_stats: Option<Arc<HotPathStats>>,
    pub tcp_relay_stats: Option<Arc<HotPathStats>>,
    pub needs_fallback_route: bool,
}

/// Immutable RCU snapshot of hot-path routing tables (swapped atomically via `ArcSwap`).
///
/// - Outbound TX: O(1) array index by `virtual_addr.port() - VIRTUAL_PORT_BASE` (zero locks, zero hashing, zero clones).
/// - Inbound Direct RX: single `FxHashMap` lookup (zero `RwLock`, zero `Instant::elapsed()`).
/// - Inbound Relay RX: single `FxHashMap` lookup (zero `RwLock`, zero `Instant::elapsed()`).
#[derive(Default)]
pub struct HotRouteTable {
    outbound_by_port: Vec<Option<HotOutboundEntry>>,
    outbound_overflow: FxHashMap<u16, HotOutboundEntry>,
    inbound_direct: FxHashMap<SocketAddr, HotInboundDirect>,
    inbound_relay: FxHashMap<SessionId, HotInboundRelay>,
}

impl HotRouteTable {
    #[inline]
    pub fn resolve_outbound(&self, virtual_addr: SocketAddr) -> Option<&HotOutboundEntry> {
        let port = virtual_addr.port();
        if port >= VIRTUAL_PORT_BASE {
            let idx = (port - VIRTUAL_PORT_BASE) as usize;
            if let Some(slot) = self.outbound_by_port.get(idx) {
                return slot.as_ref();
            }
        }
        self.outbound_overflow.get(&port)
    }

    #[inline]
    pub fn lookup_direct_rx(&self, remote: SocketAddr) -> Option<&HotInboundDirect> {
        self.inbound_direct.get(&remote)
    }

    #[inline]
    pub fn lookup_relay_rx(&self, session_id: &SessionId) -> Option<&HotInboundRelay> {
        self.inbound_relay.get(session_id)
    }
}

/// Tuned BBR initial congestion window (32 KiB = ~26 packets).
///
/// NOTE: `quinn-proto`'s `BbrConfig::default()` defaults to 200 * 1200 = 240 KiB, which dumps
/// an oversized burst at connection startup / after path migration and blows up home router and
/// VPS relay queues on WAN links. 32 KiB avoids startup tail drops while BBR Startup (2.885x/RTT)
/// still reaches >250 KiB in just 2 RTTs.
pub const TUNED_BBR_INITIAL_WINDOW_BYTES: u64 = 32 * 1024;

/// Builds a WAN/relay-safe `BbrConfig` with bounded initial congestion window.
pub fn build_tuned_bbr_config() -> BbrConfig {
    let mut cfg = BbrConfig::default();
    cfg.initial_window(TUNED_BBR_INITIAL_WINDOW_BYTES);
    cfg
}

/// BBR congestion controller factory wired to a session's `migration_epoch`.
///
/// Whenever `PathManager` detects a cross-tier switch (Direct <-> Relay) or sustained
/// RTT jump, incrementing `migration_epoch` immediately resets the inner BBR controller's `min_rtt`,
/// bandwidth filter, and `cwnd` on the very next packet/ACK without tearing down the QUIC connection.
pub struct PathAwareBbrFactory {
    bbr_cfg: Arc<BbrConfig>,
    migration_epoch: Arc<AtomicU64>,
    reset_count: Arc<AtomicU64>,
}

impl PathAwareBbrFactory {
    pub fn new(migration_epoch: Arc<AtomicU64>) -> Self {
        Self {
            bbr_cfg: Arc::new(build_tuned_bbr_config()),
            migration_epoch,
            reset_count: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn reset_count_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.reset_count)
    }
}

impl ControllerFactory for PathAwareBbrFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let seen_epoch = self.migration_epoch.load(Ordering::Acquire);
        let inner = Arc::clone(&self.bbr_cfg).build(now, current_mtu);
        Box::new(PathAwareBbrController {
            bbr_cfg: Arc::clone(&self.bbr_cfg),
            inner,
            migration_epoch: Arc::clone(&self.migration_epoch),
            seen_epoch,
            current_mtu,
            reset_count: Arc::clone(&self.reset_count),
        })
    }
}

struct PathAwareBbrController {
    bbr_cfg: Arc<BbrConfig>,
    inner: Box<dyn Controller>,
    migration_epoch: Arc<AtomicU64>,
    seen_epoch: u64,
    current_mtu: u16,
    reset_count: Arc<AtomicU64>,
}

impl PathAwareBbrController {
    #[inline]
    fn maybe_reset(&mut self, now: Instant) {
        let cur = self.migration_epoch.load(Ordering::Relaxed);
        if cur != self.seen_epoch {
            self.seen_epoch = cur;
            self.inner = Arc::clone(&self.bbr_cfg).build(now, self.current_mtu);
            self.reset_count.fetch_add(1, Ordering::Relaxed);
            debug!(
                epoch = cur,
                mtu = self.current_mtu,
                "PathAwareBbrController reset BBR state on path migration"
            );
        }
    }
}

impl Controller for PathAwareBbrController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.maybe_reset(now);
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.maybe_reset(now);
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.maybe_reset(now);
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.maybe_reset(now);
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu;
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        self.inner.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            bbr_cfg: Arc::clone(&self.bbr_cfg),
            inner: self.inner.clone_box(),
            migration_epoch: Arc::clone(&self.migration_epoch),
            seen_epoch: self.seen_epoch,
            current_mtu: self.current_mtu,
            reset_count: Arc::clone(&self.reset_count),
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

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

/// NAT-aware P3 hole-punching strategy selected from `(local_nat, peer_nat)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchStrategy {
    /// Exact candidate punching only (Cone<->Cone, Symmetric->Cone, or SymmetricRandom<->SymmetricRandom).
    ExactOnly,
    /// Local Cone (or Unknown) spraying monotonically along peer's measured sequential NAT stride.
    ConeToSymmetricSequential,
    /// Both peers are SymmetricSequential: Initiator scans ascending (+1 slope), Responder descending (-1 slope).
    SymmetricSequentialCross,
    /// Local Cone facing peer SymmetricRandom: trigger coordinated Birthday Paradox multi-socket rounds.
    ConeToSymmetricRandomBirthday,
    /// Legacy/single-port fallback when NAT mapping behavior is Unknown: bounded monotonic-first spray.
    UnknownBoundedFallback,
}

/// Parameters for triggering a coordinated Birthday Paradox multi-socket punch round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BirthdayPlan {
    pub cone_addr: SocketAddr,
    pub sym_ip: IpAddr,
    pub range_min: u16,
    pub range_max: u16,
}

/// Returned handles when registering a new session with `PathManager`.
pub struct RegisteredSession {
    pub virtual_addr: SocketAddr,
    pub ready_notify: Arc<Notify>,
    pub direct_ready_notify: Arc<Notify>,
    pub probe_wakeup: Arc<Notify>,
    pub event_tx: broadcast::Sender<PathEvent>,
    /// Incremented on every cross-tier (Direct <-> Relay) or order-of-magnitude RTT switch
    /// after QUIC handshake completes so `PathAwareBbrController` resets BBR immediately.
    pub migration_epoch: Arc<AtomicU64>,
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
    /// Shared lock-free TX/RX counters & coarse timestamps (relative to `PathManager::clock_start`).
    pub stats: Arc<HotPathStats>,
    /// Elapsed ms since `PathManager::clock_start` of last ICE triggered check ping (`u64::MAX` = never).
    pub last_triggered_ping_ms: u64,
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
            stats: Arc::new(HotPathStats::new()),
            last_triggered_ping_ms: u64::MAX,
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
            tx_packets: self.stats.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.stats.rx_packets.load(Ordering::Relaxed),
        }
    }

    pub fn is_healthy(&self) -> bool {
        matches!(self.state, PathState::Verified | PathState::Active)
    }
}

pub struct SessionRouting {
    pub session_id: SessionId,
    pub session_key: SessionKey,
    pub is_initiator: bool,
    pub local_nat: NatMappingKind,
    pub peer_nat: NatMappingKind,
    pub punch_strategy: PunchStrategy,
    /// Defer probing peer's P0 LAN addresses during initial Symmetric punch burst when public IPs differ.
    pub defer_lan_probes: bool,
    /// Initial virtual SocketAddr (epoch 0: `198.18.0.2:<port>`).
    pub virtual_addr: SocketAddr,
    /// Current inbound virtual SocketAddr stamped into `RecvMeta.addr`.
    /// On Responder (QUIC Server), advances to a distinct IP on cross-tier / RTT-jump transitions
    /// after handshake completes to trigger Quinn's native `migrate()` (resetting BBR, RTT & PMTUD).
    /// On Initiator (QUIC Client), stays equal to `virtual_addr` per RFC 9000 client rules while
    /// `migration_epoch` resets `PathAwareBbrController`.
    pub rx_virtual_addr: SocketAddr,
    pub quic_established: bool,
    pub migration_epoch: Arc<AtomicU64>,
    pub last_migration_at: Option<Instant>,
    /// Monotonic counter bumped on CandidateTrickle or direct-path loss to trigger a brief rapid re-punch burst.
    pub rapid_burst_seq: u64,
    pub relay: RelayRuntime,
    pub paths: Vec<PathEntry>,
    pub next_path_id: u32,
    pub active_path_id: Option<u32>,
    /// Exact route where the latest QUIC packet arrived before active_path_id is elected.
    /// Kept separate from control-plane `last_rx_route` so one-way PunchPings never hijack QUIC replies.
    pub last_quic_rx_route: Option<PathRoute>,
    /// General fallback route from control packets if no QUIC route has been recorded yet.
    pub last_rx_route: Option<PathRoute>,
    pub ready_notify: Arc<Notify>,
    pub direct_ready_notify: Arc<Notify>,
    pub probe_wakeup: Arc<Notify>,
    pub event_tx: broadcast::Sender<PathEvent>,
    pub created_at: Instant,
    /// Local candidates advertised at session start (for deduping & classifying relay-observed addrs).
    pub local_candidates: Vec<Candidate>,
    pub advertised_local_addrs: HashSet<SocketAddr>,
    pub local_public_v4: Option<SocketAddr>,
    /// Peer's reflexive/public IPv4 candidates (used to rebuild predictive targets on trickle/NAT updates).
    pub peer_public_v4_cands: Vec<SocketAddr>,
    /// Predictive port-spray or cross-slope targets around peer's reflexive IP:port.
    pub predictive_targets: Vec<SocketAddr>,
    pub predictive_max_passes: u32,
    pub predictive_version: u64,
    /// Pending predictive / Birthday ping nonces -> send timestamp for accurate RTT upon hit.
    pub predictive_pings: HashMap<u64, Instant>,
    /// Outbound CandidateTrickle items queued from Relay BindAck observed addresses.
    pub pending_trickles: Vec<(Candidate, Option<NatMappingKind>)>,
}

impl SessionRouting {
    pub fn select_punch_strategy(local_nat: NatMappingKind, peer_nat: NatMappingKind) -> PunchStrategy {
        match (local_nat, peer_nat) {
            (NatMappingKind::EndpointIndependent, NatMappingKind::EndpointIndependent) => {
                PunchStrategy::ExactOnly
            }
            (NatMappingKind::EndpointIndependent, NatMappingKind::SymmetricSequential { .. }) => {
                PunchStrategy::ConeToSymmetricSequential
            }
            (NatMappingKind::EndpointIndependent, NatMappingKind::SymmetricRandom { .. }) => {
                PunchStrategy::ConeToSymmetricRandomBirthday
            }
            (NatMappingKind::EndpointIndependent, NatMappingKind::Unknown) => {
                PunchStrategy::UnknownBoundedFallback
            }
            // Never spray peer ports when we are Symmetric facing Cone or SymmetricRandom:
            // spraying only consumes our own Symmetric NAT ports and hurts reachability!
            (NatMappingKind::SymmetricSequential { .. }, NatMappingKind::EndpointIndependent)
            | (NatMappingKind::SymmetricRandom { .. }, NatMappingKind::EndpointIndependent)
            | (NatMappingKind::SymmetricRandom { .. }, NatMappingKind::SymmetricRandom { .. })
            | (NatMappingKind::SymmetricSequential { .. }, NatMappingKind::SymmetricRandom { .. })
            | (NatMappingKind::SymmetricRandom { .. }, NatMappingKind::SymmetricSequential { .. })
            | (NatMappingKind::SymmetricSequential { .. }, NatMappingKind::Unknown)
            | (NatMappingKind::SymmetricRandom { .. }, NatMappingKind::Unknown) => {
                PunchStrategy::ExactOnly
            }
            (NatMappingKind::SymmetricSequential { .. }, NatMappingKind::SymmetricSequential { .. }) => {
                PunchStrategy::SymmetricSequentialCross
            }
            (NatMappingKind::Unknown, NatMappingKind::SymmetricSequential { .. }) => {
                PunchStrategy::ConeToSymmetricSequential
            }
            (NatMappingKind::Unknown, NatMappingKind::EndpointIndependent) => {
                PunchStrategy::ExactOnly
            }
            (NatMappingKind::Unknown, NatMappingKind::SymmetricRandom { .. })
            | (NatMappingKind::Unknown, NatMappingKind::Unknown) => {
                PunchStrategy::UnknownBoundedFallback
            }
        }
    }

    /// Rebuilds the NAT-aware predictive/cross-slope target schedule.
    pub fn rebuild_predictive_targets(&mut self) {
        self.punch_strategy = Self::select_punch_strategy(self.local_nat, self.peer_nat);
        self.predictive_targets.clear();
        self.predictive_version = self.predictive_version.wrapping_add(1);

        let mut excluded: HashSet<SocketAddr> = self.advertised_local_addrs.clone();
        for p in &self.paths {
            if let PathRoute::DirectUdp { remote } = p.route {
                excluded.insert(remote);
            }
        }

        match self.punch_strategy {
            PunchStrategy::ExactOnly | PunchStrategy::ConeToSymmetricRandomBirthday => {
                self.predictive_max_passes = 0;
            }
            PunchStrategy::ConeToSymmetricSequential => {
                self.predictive_max_passes = 2;
                let (stride, hint_last) = match self.peer_nat {
                    NatMappingKind::SymmetricSequential { stride, last_port } => (
                        if stride == 0 { 1 } else { stride as i32 },
                        Some(last_port),
                    ),
                    _ => (1, None),
                };
                let dir = if stride >= 0 { 1 } else { -1 };
                for &base_addr in &self.peer_public_v4_cands {
                    let ip = base_addr.ip();
                    let base_port = hint_last.unwrap_or(base_addr.port()) as i32;
                    if stride.abs() > 4 {
                        // Busy CGNAT drift (large observed delta between probe 1 & 2):
                        // interleave fine +1..+24 steps with +k*stride right from batch 0 so both
                        // true +1 busy CGNATs and large-stride hardware NATs hit in the first 80ms!
                        for k in 1..=24 {
                            for cand_port in [base_port + k * dir, base_port + k * stride] {
                                if (1024..=65535).contains(&cand_port) {
                                    let target = SocketAddr::new(ip, cand_port as u16);
                                    if excluded.insert(target) {
                                        self.predictive_targets.push(target);
                                    }
                                }
                            }
                        }
                        for k in 25..=48 {
                            let cand_port = base_port + k * stride;
                            if (1024..=65535).contains(&cand_port) {
                                let target = SocketAddr::new(ip, cand_port as u16);
                                if excluded.insert(target) {
                                    self.predictive_targets.push(target);
                                }
                            }
                        }
                    } else {
                        // 1. Primary monotonic stride progression (+1*s .. +48*s)
                        for k in 1..=48 {
                            let cand_port = base_port + k * stride;
                            if (1024..=65535).contains(&cand_port) {
                                let target = SocketAddr::new(ip, cand_port as u16);
                                if excluded.insert(target) {
                                    self.predictive_targets.push(target);
                                }
                            }
                        }
                        // 2. If stride > 1, also cover intermediate single-port offsets in case of CGNAT/OS +1 bumps
                        if stride.abs() > 1 {
                            for d in 1..=24 {
                                let cand_port = base_port + d * dir;
                                if (1024..=65535).contains(&cand_port) {
                                    let target = SocketAddr::new(ip, cand_port as u16);
                                    if excluded.insert(target) {
                                        self.predictive_targets.push(target);
                                    }
                                }
                            }
                        }
                    }
                    // 3. Small opposite-direction fallback
                    for d in 1..=4 {
                        let cand_port = base_port - d * dir;
                        if (1024..=65535).contains(&cand_port) {
                            let target = SocketAddr::new(ip, cand_port as u16);
                            if excluded.insert(target) {
                                self.predictive_targets.push(target);
                            }
                        }
                    }
                }
            }
            PunchStrategy::SymmetricSequentialCross => {
                // Slope +1 (Initiator ascending) vs Slope -1 (Responder descending) intersection.
                // 1 linear traversal executes Pass 1 (48) + Pass 2 parity-flipped (48) [+ Pass 3 +1 shift if stride>1].
                self.predictive_max_passes = 1;
                let Some(&peer_addr) = self.peer_public_v4_cands.first() else {
                    return;
                };
                let (step_p, base_port) = match self.peer_nat {
                    NatMappingKind::SymmetricSequential { stride, last_port } => (
                        if stride == 0 { 1 } else { stride as i32 },
                        last_port as i32,
                    ),
                    _ => (1, peer_addr.port() as i32),
                };
                let ip = peer_addr.ip();
                let r: i32 = 48;

                // Pass 1: Initiator ascends (1..=R), Responder descends (R..=1)
                for idx in 0..r {
                    let port = if self.is_initiator {
                        base_port + (1 + idx) * step_p
                    } else {
                        base_port + (r - idx) * step_p
                    };
                    if (1024..=65535).contains(&port) {
                        self.predictive_targets.push(SocketAddr::new(ip, port as u16));
                    }
                }
                // Pass 2: parity-flip shift (+1 stride on Responder relative to +R) so odd drift parity hits!
                for idx in 0..r {
                    let port = if self.is_initiator {
                        base_port + (1 + r + idx) * step_p
                    } else {
                        base_port + (1 + 2 * r - idx) * step_p
                    };
                    if (1024..=65535).contains(&port) {
                        self.predictive_targets.push(SocketAddr::new(ip, port as u16));
                    }
                }
                // Pass 3: if stride > 1, +1 port offset pass recovers from an odd OS port-collision bump
                if step_p.abs() > 1 {
                    let r3: i32 = 32;
                    let bump = step_p.signum();
                    for idx in 0..r3 {
                        let port = if self.is_initiator {
                            base_port + (1 + 2 * r + idx) * step_p + bump
                        } else {
                            base_port + (2 * r + r3 - idx) * step_p + bump
                        };
                        if (1024..=65535).contains(&port) {
                            self.predictive_targets.push(SocketAddr::new(ip, port as u16));
                        }
                    }
                }
            }
            PunchStrategy::UnknownBoundedFallback => {
                // Monotonic-first bounded fallback (+1..+24, then -1..-8), max 2 passes.
                self.predictive_max_passes = 2;
                for &base_addr in &self.peer_public_v4_cands {
                    let ip = base_addr.ip();
                    let base_port = base_addr.port() as i32;
                    for delta in 1..=24 {
                        let cand_port = base_port + delta;
                        if (1024..=65535).contains(&cand_port) {
                            let target = SocketAddr::new(ip, cand_port as u16);
                            if excluded.insert(target) {
                                self.predictive_targets.push(target);
                            }
                        }
                    }
                    for delta in 1..=8 {
                        let cand_port = base_port - delta;
                        if (1024..=65535).contains(&cand_port) {
                            let target = SocketAddr::new(ip, cand_port as u16);
                            if excluded.insert(target) {
                                self.predictive_targets.push(target);
                            }
                        }
                    }
                }
            }
        }
    }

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
        self.last_quic_rx_route.or(self.last_rx_route)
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

        let prev_full = current_id.and_then(|id| {
            self.paths
                .iter()
                .find(|p| p.path_id == id)
                .map(|p| (p.priority, p.route, p.rtt_ewma_ms))
        });
        let prev = prev_full.map(|(prio, route, _)| (prio, route));

        for p in &mut self.paths {
            if p.path_id == best_id {
                p.state = PathState::Active;
            } else if p.state == PathState::Active {
                p.state = PathState::Verified;
            }
        }
        self.active_path_id = Some(best_id);

        // Expose significant path transitions (Direct <-> Relay, or sustained >=3x / >=30ms RTT
        // jump after cooldown) to Quinn so BBR cwnd/min_rtt, RTT/PTO, and PMTUD reset cleanly.
        if self.quic_established {
            if let Some((prev_prio, _, prev_rtt)) = prev_full {
                let tier_crossed = prev_prio.is_direct() != best_prio.is_direct();
                let cooldown_ok = self
                    .last_migration_at
                    .map(|t| t.elapsed() >= Duration::from_millis(2500))
                    .unwrap_or(true);
                let rtt_jumped = cooldown_ok
                    && match (prev_rtt, best_rtt) {
                        (Some(a), Some(b)) => {
                            let hi = a.max(b);
                            let lo = a.min(b).max(1.0);
                            hi >= lo * 3.0 && (hi - lo) >= 30.0
                        }
                        _ => false,
                    };
                if tier_crossed || rtt_jumped {
                    self.last_migration_at = Some(Instant::now());
                    let new_epoch = self.migration_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                    if !self.is_initiator {
                        self.rx_virtual_addr =
                            virtual_addr_for_epoch(self.virtual_addr.port(), new_epoch);
                    }
                    info!(
                        session = ?self.session_id,
                        is_initiator = self.is_initiator,
                        new_epoch,
                        rx_virtual_addr = %self.rx_virtual_addr,
                        tier_crossed,
                        rtt_jumped,
                        "signaled QUIC path migration / BBR reset"
                    );
                }
            }
        }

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
///
/// Control-plane updates mutate `sessions` under a write lock and atomically swap a compact
/// immutable `HotRouteTable` via `ArcSwap`. Packet TX/RX hot paths never acquire `RwLock`,
/// never call `Instant::elapsed()`, and never clone `RelayRuntime`.
pub struct PathManager {
    sessions: RwLock<HashMap<SessionId, SessionRouting>>,
    virtual_to_session: RwLock<HashMap<SocketAddr, SessionId>>,
    remote_udp_to_session: RwLock<HashMap<SocketAddr, SessionId>>,
    hot_routes: ArcSwap<HotRouteTable>,
    any_tcp_outbound: AtomicBool,
    clock_start: Instant,
    coarse_now_ms: Arc<AtomicU64>,
    clock_ticker_active: AtomicBool,
    next_virtual_port: AtomicU16,
    pub path_timeout: Duration,
}

impl PathManager {
    pub fn new(path_timeout: Duration) -> Arc<Self> {
        let clock_start = Instant::now();
        let coarse_now_ms = Arc::new(AtomicU64::new(0));
        let mut ticker_active = false;

        // Single 50ms coarse-clock ticker tied via Weak<AtomicU64> so it exits automatically
        // when this PathManager is dropped (zero leaked tasks across tests).
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&coarse_now_ms);
            handle.spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(50));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    let Some(clock) = weak.upgrade() else {
                        break;
                    };
                    clock.store(
                        clock_start.elapsed().as_millis() as u64,
                        Ordering::Relaxed,
                    );
                }
            });
            ticker_active = true;
        }

        Arc::new(Self {
            sessions: RwLock::new(HashMap::new()),
            virtual_to_session: RwLock::new(HashMap::new()),
            remote_udp_to_session: RwLock::new(HashMap::new()),
            hot_routes: ArcSwap::from_pointee(HotRouteTable::default()),
            any_tcp_outbound: AtomicBool::new(false),
            clock_start,
            coarse_now_ms,
            clock_ticker_active: AtomicBool::new(ticker_active),
            next_virtual_port: AtomicU16::new(VIRTUAL_PORT_BASE),
            path_timeout,
        })
    }

    /// Wait-free load of the current hot-path routing snapshot.
    #[inline]
    pub fn load_hot_routes(&self) -> Guard<Arc<HotRouteTable>> {
        self.hot_routes.load()
    }

    /// Coarse monotonic timestamp (ms since PathManager creation, 50ms resolution).
    /// Zero syscalls on the hot path when running inside a Tokio runtime.
    #[inline]
    pub fn coarse_now_ms(&self) -> u64 {
        if self.clock_ticker_active.load(Ordering::Relaxed) {
            self.coarse_now_ms.load(Ordering::Relaxed)
        } else {
            self.clock_start.elapsed().as_millis() as u64
        }
    }

    #[inline]
    fn exact_now_ms(&self) -> u64 {
        let ms = self.clock_start.elapsed().as_millis() as u64;
        self.coarse_now_ms.store(ms, Ordering::Relaxed);
        ms
    }

    /// Rebuilds the immutable `HotRouteTable` from `sessions` and swaps it atomically.
    /// Must be called while holding `sessions.write()` to guarantee linearizable updates.
    fn publish_hot_table(&self, sessions: &HashMap<SessionId, SessionRouting>) {
        let mut table = HotRouteTable::default();
        let mut max_idx: Option<usize> = None;

        for sess in sessions.values() {
            let port = sess.virtual_addr.port();
            if port >= VIRTUAL_PORT_BASE {
                let idx = (port - VIRTUAL_PORT_BASE) as usize;
                if idx < 4096 {
                    max_idx = Some(max_idx.map_or(idx, |m| m.max(idx)));
                }
            }
        }
        if let Some(m) = max_idx {
            table.outbound_by_port.resize_with(m + 1, || None);
        }

        let mut any_tcp = false;
        for (&sid, sess) in sessions {
            let relay_meta = HotRelayMeta {
                role: sess.relay.role,
                auth_tag: sess.relay.auth_tag,
                expires_unix_sec: sess.relay.expires_unix_sec,
            };

            if let Some(route) = sess.outbound_route() {
                if route == PathRoute::TcpTlsRelay {
                    any_tcp = true;
                }
                let stats = sess
                    .paths
                    .iter()
                    .find(|p| p.route == route)
                    .map(|p| Arc::clone(&p.stats));
                let entry = HotOutboundEntry {
                    session_id: sid,
                    route,
                    relay_meta,
                    tcp_tx: match route {
                        PathRoute::TcpTlsRelay => sess.relay.tcp_tx.clone(),
                        _ => None,
                    },
                    stats,
                };
                let port = sess.virtual_addr.port();
                if port >= VIRTUAL_PORT_BASE {
                    let idx = (port - VIRTUAL_PORT_BASE) as usize;
                    if idx < table.outbound_by_port.len() {
                        table.outbound_by_port[idx] = Some(entry);
                    } else {
                        table.outbound_overflow.insert(port, entry);
                    }
                } else {
                    table.outbound_overflow.insert(port, entry);
                }
            }

            let needs_fallback = sess.active_path_id.is_none();
            let mut udp_relay_stats = None;
            let mut tcp_relay_stats = None;
            for p in &sess.paths {
                match p.route {
                    PathRoute::DirectUdp { remote } => {
                        table.inbound_direct.insert(
                            remote,
                            HotInboundDirect {
                                session_id: sid,
                                rx_virtual_addr: sess.rx_virtual_addr,
                                stats: Arc::clone(&p.stats),
                                needs_fallback_route: needs_fallback
                                    && sess.last_quic_rx_route != Some(p.route),
                            },
                        );
                    }
                    PathRoute::UdpRelay { .. } => {
                        udp_relay_stats = Some(Arc::clone(&p.stats));
                    }
                    PathRoute::TcpTlsRelay => {
                        tcp_relay_stats = Some(Arc::clone(&p.stats));
                    }
                }
            }
            table.inbound_relay.insert(
                sid,
                HotInboundRelay {
                    rx_virtual_addr: sess.rx_virtual_addr,
                    udp_relay_stats,
                    tcp_relay_stats,
                    needs_fallback_route: needs_fallback,
                },
            );
        }

        self.any_tcp_outbound.store(any_tcp, Ordering::Release);
        self.hot_routes.store(Arc::new(table));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_session(
        &self,
        session_id: SessionId,
        session_key: SessionKey,
        is_initiator: bool,
        local_nat: NatMappingKind,
        peer_nat: NatMappingKind,
        peer_candidates: &[Candidate],
        local_candidates: &[Candidate],
        relay: RelayRuntime,
    ) -> RegisteredSession {
        let port = self.next_virtual_port.fetch_add(1, Ordering::Relaxed);
        let virtual_addr = virtual_addr_for_epoch(port, 0);
        let ready_notify = Arc::new(Notify::new());
        let direct_ready_notify = Arc::new(Notify::new());
        let probe_wakeup = Arc::new(Notify::new());
        let migration_epoch = Arc::new(AtomicU64::new(0));
        let (event_tx, _) = broadcast::channel(64);

        let advertised_local_addrs: HashSet<SocketAddr> =
            local_candidates.iter().map(|c| c.addr).collect();
        let local_public_v4 = local_candidates
            .iter()
            .find(|c| {
                matches!(
                    c.priority,
                    PathPriority::UdpNatPunch | PathPriority::PublicIpv4Direct
                ) && c.addr.is_ipv4()
            })
            .map(|c| c.addr);
        let peer_public_v4_cands: Vec<SocketAddr> = peer_candidates
            .iter()
            .filter(|c| {
                matches!(
                    c.priority,
                    PathPriority::UdpNatPunch | PathPriority::PublicIpv4Direct
                ) && c.addr.is_ipv4()
            })
            .map(|c| c.addr)
            .collect();
        let defer_lan_probes = local_nat.is_symmetric()
            && peers_share_public_ipv4(local_candidates, peer_candidates) == Some(false);

        let mut routing = SessionRouting {
            session_id,
            session_key,
            is_initiator,
            local_nat,
            peer_nat,
            punch_strategy: PunchStrategy::ExactOnly,
            defer_lan_probes,
            virtual_addr,
            rx_virtual_addr: virtual_addr,
            quic_established: false,
            migration_epoch: Arc::clone(&migration_epoch),
            last_migration_at: None,
            rapid_burst_seq: 0,
            relay: relay.clone(),
            paths: Vec::new(),
            next_path_id: 1,
            active_path_id: None,
            last_quic_rx_route: None,
            last_rx_route: None,
            ready_notify: Arc::clone(&ready_notify),
            direct_ready_notify: Arc::clone(&direct_ready_notify),
            probe_wakeup: Arc::clone(&probe_wakeup),
            event_tx: event_tx.clone(),
            created_at: Instant::now(),
            local_candidates: local_candidates.to_vec(),
            advertised_local_addrs,
            local_public_v4,
            peer_public_v4_cands,
            predictive_targets: Vec::new(),
            predictive_max_passes: 0,
            predictive_version: 0,
            predictive_pings: HashMap::new(),
            pending_trickles: Vec::new(),
        };

        let mut remote_map = self.remote_udp_to_session.write();
        for cand in peer_candidates {
            if cand.priority.is_direct() {
                routing.add_or_get_path(cand.priority, PathRoute::DirectUdp { remote: cand.addr });
                remote_map.insert(cand.addr, session_id);
            }
        }
        drop(remote_map);

        routing.rebuild_predictive_targets();
        debug!(
            ?session_id,
            is_initiator,
            ?local_nat,
            ?peer_nat,
            strategy = ?routing.punch_strategy,
            predictive_targets = routing.predictive_targets.len(),
            defer_lan_probes,
            "session NAT punch strategy initialized"
        );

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
        {
            let mut sessions = self.sessions.write();
            sessions.insert(session_id, routing);
            self.publish_hot_table(&sessions);
        }

        RegisteredSession {
            virtual_addr,
            ready_notify,
            direct_ready_notify,
            probe_wakeup,
            event_tx,
            migration_epoch,
        }
    }

    pub fn unregister_session(&self, session_id: SessionId) {
        let mut sessions = self.sessions.write();
        if let Some(routing) = sessions.remove(&session_id) {
            self.virtual_to_session
                .write()
                .remove(&routing.virtual_addr);
            let mut rmap = self.remote_udp_to_session.write();
            rmap.retain(|_, sid| *sid != session_id);
            self.publish_hot_table(&sessions);
        }
    }

    /// Marks the QUIC handshake as complete so subsequent cross-tier or RTT-jump path switches
    /// notify Quinn (native Server migration + Client `PathAwareBbrController` reset).
    pub fn mark_quic_established(&self, session_id: SessionId) {
        let mut sessions = self.sessions.write();
        if let Some(sess) = sessions.get_mut(&session_id) {
            sess.quic_established = true;
            self.publish_hot_table(&sessions);
        }
    }

    pub fn migration_epoch(&self, session_id: SessionId) -> u64 {
        self.sessions
            .read()
            .get(&session_id)
            .map(|s| s.migration_epoch.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    pub fn rx_virtual_addr(&self, session_id: SessionId) -> Option<SocketAddr> {
        self.sessions
            .read()
            .get(&session_id)
            .map(|s| s.rx_virtual_addr)
    }

    /// Slow-path update for `last_quic_rx_route` when a QUIC packet arrives before initial path election.
    pub fn record_fallback_rx_route(&self, session_id: SessionId, route: PathRoute) {
        let mut sessions = self.sessions.write();
        if let Some(sess) = sessions.get_mut(&session_id) {
            if sess.active_path_id.is_none() && sess.last_quic_rx_route != Some(route) {
                sess.last_quic_rx_route = Some(route);
                self.publish_hot_table(&sessions);
            }
        }
    }

    /// Adds a dynamically trickled peer candidate (and optional updated peer NAT hint),
    /// rebuilding predictive targets and waking the prober immediately.
    pub fn add_trickle_candidate(
        &self,
        session_id: SessionId,
        cand: Candidate,
        peer_nat_update: Option<NatMappingKind>,
    ) {
        if !cand.priority.is_direct() {
            return;
        }
        self.remote_udp_to_session
            .write()
            .insert(cand.addr, session_id);
        let mut sessions = self.sessions.write();
        if let Some(sess) = sessions.get_mut(&session_id) {
            sess.add_or_get_path(cand.priority, PathRoute::DirectUdp { remote: cand.addr });
            let mut needs_rebuild = false;
            if matches!(
                cand.priority,
                PathPriority::UdpNatPunch | PathPriority::PublicIpv4Direct
            ) && cand.addr.is_ipv4()
                && !sess.peer_public_v4_cands.contains(&cand.addr)
            {
                sess.peer_public_v4_cands.push(cand.addr);
                needs_rebuild = true;
            }
            if let Some(hint) = peer_nat_update {
                if hint != NatMappingKind::Unknown && sess.peer_nat != hint {
                    sess.peer_nat = hint;
                    needs_rebuild = true;
                }
            }
            if needs_rebuild {
                sess.rebuild_predictive_targets();
            }
            sess.rapid_burst_seq = sess.rapid_burst_seq.wrapping_add(1);
            sess.probe_wakeup.notify_one();
            self.publish_hot_table(&sessions);
        }
    }

    /// Records a live reflexive UDP address returned inside P4 `RelayKind::BindAck`.
    /// If it wasn't advertised yet (e.g. initial probe missed or unconfigured), queues a `CandidateTrickle`.
    pub fn record_relay_observed_addr(&self, session_id: SessionId, observed: SocketAddr) {
        if let Some(sess) = self.sessions.write().get_mut(&session_id) {
            if !sess.advertised_local_addrs.insert(observed) {
                return;
            }
            let cand = classify_reflexive_candidate(observed, &sess.local_candidates);
            if observed.is_ipv4() {
                if let Some(prev) = sess.local_public_v4 {
                    if sess.local_nat == NatMappingKind::Unknown {
                        let inferred = NatMappingKind::infer_from_dual_probe(prev, observed);
                        sess.local_nat = inferred;
                        sess.rebuild_predictive_targets();
                    }
                } else {
                    sess.local_public_v4 = Some(observed);
                }
            }
            let hint = if sess.local_nat != NatMappingKind::Unknown {
                Some(sess.local_nat)
            } else {
                None
            };
            sess.pending_trickles.push((cand, hint));
            sess.probe_wakeup.notify_one();
        }
    }

    pub fn take_pending_trickles(
        &self,
        session_id: SessionId,
    ) -> Vec<(Candidate, Option<NatMappingKind>)> {
        let mut sessions = self.sessions.write();
        let Some(sess) = sessions.get_mut(&session_id) else {
            return Vec::new();
        };
        std::mem::take(&mut sess.pending_trickles)
    }

    pub fn session_key(&self, session_id: SessionId) -> Option<SessionKey> {
        self.sessions.read().get(&session_id).map(|s| s.session_key)
    }

    pub fn virtual_addr_for_session(&self, session_id: SessionId) -> Option<SocketAddr> {
        self.hot_routes
            .load()
            .lookup_relay_rx(&session_id)
            .map(|r| r.rx_virtual_addr)
    }

    pub fn lookup_session_by_remote_udp(&self, remote: SocketAddr) -> Option<(SessionId, SocketAddr)> {
        self.hot_routes
            .load()
            .lookup_direct_rx(remote)
            .map(|e| (e.session_id, e.rx_virtual_addr))
    }

    /// Compatibility wrapper resolving outbound route via the lock-free `HotRouteTable`.
    /// Hot callers (`MuxSocket::try_send`) should borrow directly from `load_hot_routes()`.
    pub fn resolve_outbound(
        &self,
        virtual_addr: SocketAddr,
    ) -> Option<(SessionId, PathRoute, Option<RelayRuntime>)> {
        let guard = self.hot_routes.load();
        let entry = guard.resolve_outbound(virtual_addr)?;
        entry.record_tx(self.coarse_now_ms());
        let relay = match entry.route {
            PathRoute::DirectUdp { .. } => None,
            PathRoute::UdpRelay { relay_addr } => Some(RelayRuntime {
                role: entry.relay_meta.role,
                auth_tag: entry.relay_meta.auth_tag,
                expires_unix_sec: entry.relay_meta.expires_unix_sec,
                relay_udp_addr: Some(relay_addr),
                relay_tcp_addr: None,
                udp_bound: true,
                tcp_bound: false,
                tcp_tx: None,
            }),
            PathRoute::TcpTlsRelay => Some(RelayRuntime {
                role: entry.relay_meta.role,
                auth_tag: entry.relay_meta.auth_tag,
                expires_unix_sec: entry.relay_meta.expires_unix_sec,
                relay_udp_addr: None,
                relay_tcp_addr: None,
                udp_bound: false,
                tcp_bound: entry.tcp_tx.is_some(),
                tcp_tx: entry.tcp_tx.clone(),
            }),
        };
        Some((entry.session_id, entry.route, relay))
    }

    pub fn mark_udp_relay_bound(&self, session_id: SessionId) {
        let mut sessions = self.sessions.write();
        if let Some(sess) = sessions.get_mut(&session_id) {
            sess.relay.udp_bound = true;
            self.publish_hot_table(&sessions);
        }
    }

    pub fn attach_tcp_relay(&self, session_id: SessionId, tx: mpsc::Sender<Vec<u8>>) {
        let mut sessions = self.sessions.write();
        if let Some(sess) = sessions.get_mut(&session_id) {
            sess.relay.tcp_bound = true;
            sess.relay.tcp_tx = Some(tx);
            if let Some(p) = sess
                .paths
                .iter_mut()
                .find(|p| p.route == PathRoute::TcpTlsRelay)
            {
                if p.state == PathState::Dead {
                    p.state = PathState::Probing;
                }
            }
            self.publish_hot_table(&sessions);
        }
    }

    pub fn detach_tcp_relay(&self, session_id: SessionId) {
        let mut sessions = self.sessions.write();
        if let Some(sess) = sessions.get_mut(&session_id) {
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
            self.publish_hot_table(&sessions);
        }
    }

    /// Returns `(strategy, version, max_passes, total_len, defer_lan_probes)` for the prober.
    pub fn punch_meta(&self, session_id: SessionId) -> Option<(PunchStrategy, u64, u32, usize, bool)> {
        let sessions = self.sessions.read();
        let sess = sessions.get(&session_id)?;
        Some((
            sess.punch_strategy,
            sess.predictive_version,
            sess.predictive_max_passes,
            sess.predictive_targets.len(),
            sess.defer_lan_probes,
        ))
    }

    /// Returns the next bounded slice of predictive/cross-slope targets.
    /// Returns empty once any direct path (P0..P3) is already healthy or `cursor >= total_len * max_passes`.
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
        let max_total = len.saturating_mul(sess.predictive_max_passes as usize);
        if len == 0 || batch_size == 0 || cursor >= max_total {
            return Vec::new();
        }
        let remaining = max_total - cursor;
        let count = batch_size.min(remaining);
        (0..count)
            .map(|i| sess.predictive_targets[(cursor + i) % len])
            .collect()
    }

    /// Returns a `BirthdayPlan` if this peer is Cone (or Unknown on lossy WAN fallback when
    /// `allow_unknown_local` is true) facing a SymmetricRandom peer and no direct path is verified.
    pub fn birthday_plan(&self, session_id: SessionId) -> Option<BirthdayPlan> {
        self.birthday_plan_with_fallback(session_id, false)
    }

    pub fn birthday_plan_with_fallback(
        &self,
        session_id: SessionId,
        allow_unknown_local: bool,
    ) -> Option<BirthdayPlan> {
        let sessions = self.sessions.read();
        let sess = sessions.get(&session_id)?;
        let eligible = sess.punch_strategy == PunchStrategy::ConeToSymmetricRandomBirthday
            || (allow_unknown_local
                && sess.local_nat == NatMappingKind::Unknown
                && matches!(sess.peer_nat, NatMappingKind::SymmetricRandom { .. }));
        if !eligible {
            return None;
        }
        if sess.paths.iter().any(|p| p.is_healthy() && p.priority.is_direct()) {
            return None;
        }
        let cone_addr = sess.local_public_v4?;
        let sym_ip = sess.peer_public_v4_cands.first()?.ip();
        let (range_min, range_max) = match sess.peer_nat {
            NatMappingKind::SymmetricRandom { range_min, range_max } => (range_min, range_max),
            _ => (1024, 65535),
        };
        Some(BirthdayPlan {
            cone_addr,
            sym_ip,
            range_min,
            range_max,
        })
    }

    /// Records a sent predictive/Birthday PunchPing nonce so RTT can be computed on hit.
    pub fn record_predictive_ping(&self, session_id: SessionId, nonce: u64) {
        if let Some(sess) = self.sessions.write().get_mut(&session_id) {
            let now = Instant::now();
            sess.predictive_pings.insert(nonce, now);
            if sess.predictive_pings.len() > 1024 {
                sess.predictive_pings
                    .retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(5));
            }
        }
    }

    /// Record a sent PunchPing on a path so RTT can be computed when PunchPong returns.
    pub fn record_ping_sent(&self, session_id: SessionId, path_id: u32, nonce: u64) {
        if let Some(sess) = self.sessions.write().get_mut(&session_id) {
            let now = Instant::now();
            let now_ms = self.exact_now_ms();
            if let Some(p) = sess.paths.iter_mut().find(|p| p.path_id == path_id) {
                p.stats.record_tx(now_ms);
                p.pending_pings.insert(nonce, now);
                if p.pending_pings.len() > 32 {
                    p.pending_pings
                        .retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(5));
                }
            }
        }
    }

    /// Handle an authenticated incoming PunchPing (including peer-reflexive candidate discovery).
    /// Returns `Some((path_id, eff_prio))` if an immediate ICE triggered reverse `PunchPing` should be sent.
    pub fn on_punch_ping(
        &self,
        session_id: SessionId,
        route: PathRoute,
        sender_priority: PathPriority,
    ) -> Option<(u32, PathPriority)> {
        if let PathRoute::DirectUdp { remote } = route {
            self.remote_udp_to_session
                .write()
                .insert(remote, session_id);
        }
        let mut sessions = self.sessions.write();
        let sess = sessions.get_mut(&session_id)?;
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
        let prev_len = sess.paths.len();
        let prev_last_rx = sess.last_rx_route;
        let pid = sess.add_or_get_path(eff_prio, route);
        let now_ms = self.exact_now_ms();
        // Only populate fallback last_rx_route if no route is known yet or this is a relay route;
        // never let an unverified one-way DirectUdp PunchPing clobber a working relay fallback.
        if sess.last_rx_route.is_none() || !matches!(route, PathRoute::DirectUdp { .. }) {
            sess.last_rx_route = Some(route);
        }

        let triggered = {
            let p = sess.paths.iter_mut().find(|p| p.path_id == pid)?;
            p.stats.record_rx(now_ms);

            // ICE Triggered Check: when a DirectUdp PunchPing arrives on an unverified path,
            // immediately fire a reverse PunchPing (debounced at 100ms) so both sides converge in 1 RTT!
            if matches!(route, PathRoute::DirectUdp { .. }) && !p.is_healthy() {
                let due = p.last_triggered_ping_ms == u64::MAX
                    || now_ms.saturating_sub(p.last_triggered_ping_ms) >= 100;
                if due {
                    p.last_triggered_ping_ms = now_ms;
                    Some((pid, p.priority))
                } else {
                    None
                }
            } else {
                None
            }
        };

        if sess.paths.len() != prev_len
            || (sess.active_path_id.is_none() && prev_last_rx != sess.last_rx_route)
        {
            self.publish_hot_table(&sessions);
        }
        triggered
    }

    /// Handle an authenticated incoming PunchPong: verify path, update EWMA RTT, and re-elect active path.
    pub fn on_punch_pong(&self, session_id: SessionId, route: PathRoute, nonce: u64) {
        self.on_punch_pong_with_ts(session_id, route, nonce, None);
    }

    /// Handle an authenticated incoming PunchPong with optional echoed `timestamp_ms` fallback
    /// for accurate RTT estimation without injecting bogus 1.0ms samples on duplicate/untracked nonces.
    pub fn on_punch_pong_with_ts(
        &self,
        session_id: SessionId,
        route: PathRoute,
        nonce: u64,
        echoed_ts_ms: Option<u64>,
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
        let now = Instant::now();
        let prev_last_rx = sess.last_rx_route;
        let prev_len = sess.paths.len();
        sess.last_rx_route = Some(route);

        let pred_sent = sess.predictive_pings.remove(&nonce);
        let pid = if let Some(p) = sess.paths.iter().find(|p| p.route == route) {
            p.path_id
        } else if let PathRoute::DirectUdp { remote } = route {
            // Dynamic promotion of a predictive / cross-slope / Birthday NAT punch hit!
            info!(session = ?session_id, %remote, "predictive/birthday NAT punch hit!");
            sess.add_or_get_path(PathPriority::UdpNatPunch, route)
        } else {
            return;
        };

        let now_ms = self.exact_now_ms();
        let sess_elapsed_ms = sess.created_at.elapsed().as_millis() as u64;
        let Some(p) = sess.paths.iter_mut().find(|p| p.path_id == pid) else {
            return;
        };

        p.stats.record_rx(now_ms);

        let measured_rtt_ms = p
            .pending_pings
            .remove(&nonce)
            .or(pred_sent)
            .map(|sent| now.duration_since(sent).as_secs_f64() * 1000.0)
            .or_else(|| {
                let ts = echoed_ts_ms?;
                if ts > 0 && sess_elapsed_ms >= ts {
                    let delta = sess_elapsed_ms - ts;
                    if delta <= 10_000 {
                        return Some(delta as f64);
                    }
                }
                None
            });

        if let Some(rtt_ms) = measured_rtt_ms {
            p.rtt_ewma_ms = Some(match p.rtt_ewma_ms {
                Some(prev) => prev * 0.75 + rtt_ms * 0.25,
                None => rtt_ms,
            });
        }

        let report_rtt = p.rtt_ewma_ms.or(measured_rtt_ms).unwrap_or(0.0);
        let was_verified = p.is_healthy();
        if !was_verified {
            p.state = PathState::Verified;
            debug!(
                session = ?session_id,
                path_id = p.path_id,
                priority = %p.priority,
                route = ?p.route,
                rtt_ms = report_rtt,
                "path verified"
            );
            let _ = sess.event_tx.send(PathEvent::Verified {
                session_id,
                path_id: p.path_id,
                priority: p.priority,
                route: p.route,
                rtt_ms: report_rtt,
            });
        }

        let is_direct = p.priority.is_direct();
        let switched = sess.reevaluate_active().is_some();
        sess.ready_notify.notify_waiters();
        if is_direct {
            sess.direct_ready_notify.notify_waiters();
        }
        if switched || !was_verified || sess.paths.len() != prev_len || prev_last_rx != Some(route) {
            self.publish_hot_table(&sessions);
        }
    }

    /// Handle an authenticated incoming `PathClose` packet: immediately mark that path Dead
    /// and fail over to the next highest-priority healthy path without waiting for `path_timeout`.
    pub fn on_path_close(&self, session_id: SessionId, route: PathRoute) {
        let mut sessions = self.sessions.write();
        let Some(sess) = sessions.get_mut(&session_id) else {
            return;
        };
        let mut degraded_evt = None;
        for p in &mut sess.paths {
            if p.route == route && p.is_healthy() {
                p.state = PathState::Dead;
                degraded_evt = Some(PathEvent::Degraded {
                    session_id,
                    path_id: p.path_id,
                    priority: p.priority,
                    route: p.route,
                });
                break;
            }
        }
        if let Some(evt) = degraded_evt {
            let _ = sess.event_tx.send(evt);
            sess.reevaluate_active();
            if !sess.paths.iter().any(|p| p.priority.is_direct() && p.is_healthy()) {
                sess.rapid_burst_seq = sess.rapid_burst_seq.wrapping_add(1);
                sess.probe_wakeup.notify_one();
            }
            self.publish_hot_table(&sessions);
        }
    }

    /// Lock-free liveness touch when a QUIC packet arrives over a route (uses `HotRouteTable` + coarse clock).
    pub fn on_quic_rx(&self, session_id: SessionId, route: PathRoute) {
        let now_ms = self.coarse_now_ms();
        let guard = self.hot_routes.load();
        let needs_fallback = match route {
            PathRoute::DirectUdp { remote } => {
                if let Some(entry) = guard.lookup_direct_rx(remote) {
                    entry.stats.record_rx(now_ms);
                    entry.needs_fallback_route
                } else {
                    false
                }
            }
            PathRoute::UdpRelay { .. } => {
                if let Some(entry) = guard.lookup_relay_rx(&session_id) {
                    if let Some(ref s) = entry.udp_relay_stats {
                        s.record_rx(now_ms);
                    }
                    entry.needs_fallback_route
                } else {
                    false
                }
            }
            PathRoute::TcpTlsRelay => {
                if let Some(entry) = guard.lookup_relay_rx(&session_id) {
                    if let Some(ref s) = entry.tcp_relay_stats {
                        s.record_rx(now_ms);
                    }
                    entry.needs_fallback_route
                } else {
                    false
                }
            }
        };
        drop(guard);
        if needs_fallback {
            self.record_fallback_rx_route(session_id, route);
        }
    }

    /// Periodically detect dead paths (no RX for `path_timeout`) and fail over seamlessly.
    pub fn check_timeouts(&self, session_id: SessionId) {
        let mut sessions = self.sessions.write();
        let Some(sess) = sessions.get_mut(&session_id) else {
            return;
        };
        let now_ms = self.exact_now_ms();
        let timeout_ms = self.path_timeout.as_millis() as u64;
        let mut degraded_any = false;
        let mut degraded_events = Vec::new();

        for p in &mut sess.paths {
            if p.is_healthy() {
                let last_rx_ms = p.stats.last_rx_ms.load(Ordering::Relaxed);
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
            if !sess.paths.iter().any(|p| p.priority.is_direct() && p.is_healthy()) {
                sess.rapid_burst_seq = sess.rapid_burst_seq.wrapping_add(1);
            }
            self.publish_hot_table(&sessions);
        }
    }

    /// Current rapid-burst sequence number (incremented on CandidateTrickle or direct-path loss).
    pub fn rapid_burst_seq(&self, session_id: SessionId) -> u64 {
        self.sessions
            .read()
            .get(&session_id)
            .map(|s| s.rapid_burst_seq)
            .unwrap_or(0)
    }

    /// Lock-free check of whether ANY active session currently routes outbound QUIC over P5 TCP/TLS.
    #[inline]
    pub fn any_session_routing_tcp(&self) -> bool {
        self.any_tcp_outbound.load(Ordering::Acquire)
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

    /// Returns `true` if any non-P5 path (P0..P4) is currently healthy.
    pub fn has_non_tcp_verified(&self, session_id: SessionId) -> bool {
        self.sessions
            .read()
            .get(&session_id)
            .map(|s| {
                s.paths
                    .iter()
                    .any(|p| p.route != PathRoute::TcpTlsRelay && p.is_healthy())
            })
            .unwrap_or(false)
    }

    /// Returns `true` if the currently active path is a direct P0..P3 path and healthy.
    pub fn active_is_direct(&self, session_id: SessionId) -> bool {
        self.sessions
            .read()
            .get(&session_id)
            .and_then(|s| s.active_path())
            .map(|p| p.priority.is_direct() && p.is_healthy())
            .unwrap_or(false)
    }

    /// Returns `true` if the currently active path is any non-TCP path (P0..P4) and healthy.
    pub fn active_is_non_tcp(&self, session_id: SessionId) -> bool {
        self.sessions
            .read()
            .get(&session_id)
            .and_then(|s| s.active_path())
            .map(|p| p.route != PathRoute::TcpTlsRelay && p.is_healthy())
            .unwrap_or(false)
    }

    /// Returns `true` if the session's P5 TCP/TLS relay tunnel is currently bound.
    pub fn has_tcp_relay_bound(&self, session_id: SessionId) -> bool {
        self.sessions
            .read()
            .get(&session_id)
            .map(|s| s.relay.tcp_bound)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punch_strategy_prevents_symmetric_self_pollution_and_bounds_spray() {
        let cone = NatMappingKind::EndpointIndependent;
        let sym_seq = NatMappingKind::SymmetricSequential {
            stride: 2,
            last_port: 40_000,
        };
        let sym_rand = NatMappingKind::SymmetricRandom {
            range_min: 32768,
            range_max: 60999,
        };

        assert_eq!(SessionRouting::select_punch_strategy(cone, cone), PunchStrategy::ExactOnly);
        assert_eq!(SessionRouting::select_punch_strategy(sym_seq, cone), PunchStrategy::ExactOnly);
        assert_eq!(SessionRouting::select_punch_strategy(sym_rand, cone), PunchStrategy::ExactOnly);
        assert_eq!(SessionRouting::select_punch_strategy(sym_rand, sym_rand), PunchStrategy::ExactOnly);
        assert_eq!(SessionRouting::select_punch_strategy(cone, sym_seq), PunchStrategy::ConeToSymmetricSequential);
        assert_eq!(SessionRouting::select_punch_strategy(cone, sym_rand), PunchStrategy::ConeToSymmetricRandomBirthday);
        assert_eq!(SessionRouting::select_punch_strategy(sym_seq, sym_seq), PunchStrategy::SymmetricSequentialCross);

        // Verify predictive_batch strictly terminates once bounded passes are exhausted.
        let pm = PathManager::new(Duration::from_secs(3));
        let sid = SessionId::random();
        let key = SessionKey::random();
        let relay = RelayRuntime {
            role: RelayRole::Initiator,
            auth_tag: [0u8; 16],
            expires_unix_sec: 9_999_999_999,
            relay_udp_addr: None,
            relay_tcp_addr: None,
            udp_bound: false,
            tcp_bound: false,
            tcp_tx: None,
        };
        let peer_cand = Candidate::new("203.0.113.5:40000".parse().unwrap(), PathPriority::UdpNatPunch);
        let local_cand = Candidate::new("198.51.100.9:50000".parse().unwrap(), PathPriority::UdpNatPunch);
        pm.register_session(sid, key, true, cone, sym_seq, &[peer_cand], &[local_cand], relay);

        let mut cursor = 0usize;
        let mut batches = 0usize;
        loop {
            let b = pm.predictive_batch(sid, cursor, 12);
            if b.is_empty() {
                break;
            }
            cursor += b.len();
            batches += 1;
            assert!(batches < 100, "predictive spray must be strictly bounded");
        }
        assert!(cursor > 0, "ConeToSymmetricSequential should produce targets");
        assert!(pm.predictive_batch(sid, cursor, 12).is_empty());
    }

    #[test]
    fn hot_route_table_lock_free_lookup_and_migration_epoch_virtual_ips() {
        let pm = PathManager::new(Duration::from_secs(3));
        let sid = SessionId::random();
        let key = SessionKey::random();
        let relay_addr: SocketAddr = "198.51.100.1:4433".parse().unwrap();
        let direct_addr: SocketAddr = "192.168.1.50:51000".parse().unwrap();
        let relay = RelayRuntime {
            role: RelayRole::Responder,
            auth_tag: [7u8; 16],
            expires_unix_sec: 9_999_999_999,
            relay_udp_addr: Some(relay_addr),
            relay_tcp_addr: None,
            udp_bound: true,
            tcp_bound: false,
            tcp_tx: None,
        };
        let reg = pm.register_session(
            sid,
            key,
            false, // Responder
            NatMappingKind::EndpointIndependent,
            NatMappingKind::EndpointIndependent,
            &[Candidate::new(direct_addr, PathPriority::LanDirect)],
            &[],
            relay,
        );

        // Verify relay path first, establish QUIC
        pm.on_punch_pong(sid, PathRoute::UdpRelay { relay_addr }, 1);
        pm.mark_quic_established(sid);
        let initial_vaddr = reg.virtual_addr;
        assert_eq!(pm.rx_virtual_addr(sid), Some(initial_vaddr));
        assert_eq!(pm.migration_epoch(sid), 0);

        // HotRouteTable O(1) outbound resolves P4 relay
        {
            let hot = pm.load_hot_routes();
            let out = hot.resolve_outbound(initial_vaddr).expect("outbound route");
            assert_eq!(out.route, PathRoute::UdpRelay { relay_addr });
            out.record_tx(100);
        }

        // Upgrade P4 -> P0 Direct after QUIC established -> migration_epoch bumps & Responder IP changes!
        pm.on_punch_pong(sid, PathRoute::DirectUdp { remote: direct_addr }, 2);
        assert_eq!(pm.migration_epoch(sid), 1);
        let migrated_vaddr = pm.rx_virtual_addr(sid).unwrap();
        assert_eq!(migrated_vaddr.port(), initial_vaddr.port());
        assert_ne!(migrated_vaddr.ip(), initial_vaddr.ip());
        assert_ne!(migrated_vaddr.ip(), IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)));

        // HotRouteTable resolves BOTH old and new virtual IPs via O(1) port index to DirectUdp!
        {
            let hot = pm.load_hot_routes();
            let out_new = hot.resolve_outbound(migrated_vaddr).expect("new vaddr");
            let out_old = hot.resolve_outbound(initial_vaddr).expect("old vaddr");
            assert_eq!(out_new.route, PathRoute::DirectUdp { remote: direct_addr });
            assert_eq!(out_old.route, PathRoute::DirectUdp { remote: direct_addr });
            let in_dir = hot.lookup_direct_rx(direct_addr).expect("direct rx");
            assert_eq!(in_dir.rx_virtual_addr, migrated_vaddr);
        }

        // PathAwareBbrController resets when migration_epoch increments
        let factory = Arc::new(PathAwareBbrFactory::new(Arc::clone(&reg.migration_epoch)));
        let reset_counter = factory.reset_count_handle();
        let now = Instant::now();
        let mut ctrl = factory.build(now, 1200);
        ctrl.on_sent(now, 1200, 1);
        assert_eq!(reset_counter.load(Ordering::Relaxed), 0);
        reg.migration_epoch.fetch_add(1, Ordering::AcqRel);
        ctrl.on_sent(now + Duration::from_millis(5), 1200, 2);
        assert_eq!(reset_counter.load(Ordering::Relaxed), 1);
        assert_eq!(
            ctrl.initial_window(),
            TUNED_BBR_INITIAL_WINDOW_BYTES,
            "BBR initial_window must be tuned to 32 KiB instead of Quinn's 240 KiB default"
        );
    }

    #[test]
    fn route_safety_path_close_instant_failover_and_busy_cgnat_interleave() {
        let pm = PathManager::new(Duration::from_secs(30));
        let sid = SessionId::random();
        let key = SessionKey::random();
        let relay_addr: SocketAddr = "198.51.100.1:7002".parse().unwrap();
        let direct_addr: SocketAddr = "203.0.113.8:40000".parse().unwrap();
        let one_way_addr: SocketAddr = "203.0.113.8:40099".parse().unwrap();
        let relay = RelayRuntime {
            role: RelayRole::Responder,
            auth_tag: [3u8; 16],
            expires_unix_sec: 9_999_999_999,
            relay_udp_addr: Some(relay_addr),
            relay_tcp_addr: None,
            udp_bound: true,
            tcp_bound: false,
            tcp_tx: None,
        };
        // Busy CGNAT delta = +20 must be classified as SymmetricSequential (within ±48)
        let busy_nat = NatMappingKind::infer_from_dual_probe(
            "203.0.113.8:40000".parse().unwrap(),
            "203.0.113.8:40020".parse().unwrap(),
        );
        assert!(matches!(
            busy_nat,
            NatMappingKind::SymmetricSequential { stride: 20, last_port: 40020 }
        ));

        let reg = pm.register_session(
            sid,
            key,
            false,
            NatMappingKind::EndpointIndependent,
            busy_nat,
            &[Candidate::new(direct_addr, PathPriority::UdpNatPunch)],
            &[],
            relay,
        );

        // First predictive batch must interleave +1 fine steps alongside +20 stride steps!
        let batch0 = pm.predictive_batch(sid, 0, 6);
        assert!(batch0.contains(&"203.0.113.8:40021".parse().unwrap()));
        assert!(batch0.contains(&"203.0.113.8:40040".parse().unwrap()));

        // Before active path is elected, QUIC arrives on P4 relay -> fallback route = P4.
        // A stray unverified one-way DirectUdp PunchPing MUST NOT hijack outbound QUIC replies!
        pm.record_fallback_rx_route(sid, PathRoute::UdpRelay { relay_addr });
        let _ = pm.on_punch_ping(
            sid,
            PathRoute::DirectUdp { remote: one_way_addr },
            PathPriority::UdpNatPunch,
        );
        let resolved = pm.resolve_outbound(reg.virtual_addr).expect("outbound");
        assert_eq!(resolved.1, PathRoute::UdpRelay { relay_addr });

        // Verify both P4 and P3; check unknown-nonce pong doesn't inject bogus 1.0ms RTT.
        pm.on_punch_pong_with_ts(sid, PathRoute::UdpRelay { relay_addr }, 99999, None);
        pm.on_punch_pong_with_ts(sid, PathRoute::DirectUdp { remote: direct_addr }, 88888, None);
        let active = pm.active_path_snapshot(sid).unwrap();
        assert_eq!(active.priority, PathPriority::UdpNatPunch);
        assert!(
            active.rtt_ms.is_none(),
            "untracked nonce must not poison rtt_ewma_ms with fake 1.0ms"
        );

        // PathClose on active direct path immediately fails over to P4 (without waiting 30s timeout!).
        pm.on_path_close(sid, PathRoute::DirectUdp { remote: direct_addr });
        let after = pm.active_path_snapshot(sid).unwrap();
        assert_eq!(after.priority, PathPriority::UdpRelay);
    }
}
