use crate::candidates::{classify_reflexive_candidate, gather_local_candidates};
use crate::mux_socket::MuxSocket;
use crate::path_manager::{
    build_tuned_bbr_config, PathAwareBbrFactory, PathEvent, PathManager, PathSnapshot, RelayRuntime,
};
use crate::prober::{spawn_session_prober, spawn_symmetric_birthday_round};
use crate::transport::{RealUdpTransport, UdpTransport};
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use p2p_proto::crypto::{CertFingerprint, SessionId, SessionKey};
use p2p_proto::priority::{Candidate, NatMappingKind};
use p2p_proto::signaling::{
    read_signal_msg, write_signal_msg, PunchSyncMode, RelayGrant, SignalMessage,
};
use p2p_proto::tls::{
    build_tls13_client_config, build_tls13_server_config, PinnedClientCertVerifier,
    PinnedServerCertVerifier, SelfSignedIdentity,
};
use p2p_proto::{SAFE_QUIC_MAX_MTU, SAFE_QUIC_MTU};
use parking_lot::RwLock;
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, EndpointConfig, MtuDiscoveryConfig, RecvStream, SendStream, ServerConfig, TransportConfig, VarInt};
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

const P2P_ALPN: &[u8] = b"p2premote/1";
const SERVER_CTRL_ALPN: &[u8] = b"p2premote-ctrl/1";

/// Verified TLS 1.3 handshake metadata for an active QUIC session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSessionInfo {
    pub tls_version: &'static str,
    pub alpn: Option<String>,
    pub server_name: Option<String>,
    pub peer_cert_fp: Option<CertFingerprint>,
}

#[derive(Clone)]
pub struct NodeConfig {
    pub peer_id: String,
    pub signal_addr: SocketAddr,
    /// Optional SHA-256 fingerprint of the signaling/relay server's TLS certificate.
    pub server_cert_fp: Option<CertFingerprint>,
    /// Server UDP address-probe endpoint (IPv4 primary).
    pub probe_v4_addr: Option<SocketAddr>,
    /// Optional secondary IPv4 UDP probe endpoint for dual-port NAT mapping & stride detection.
    /// When `None`, automatically derived from the server's `Registered.probe_v4_addrs` if `probe_v4_addr` is set.
    pub probe_v4_alt_addr: Option<SocketAddr>,
    /// Server UDP address-probe endpoint (IPv6).
    pub probe_v6_addr: Option<SocketAddr>,
    pub udp_v4_bind: SocketAddr,
    pub udp_v6_bind: Option<SocketAddr>,
    /// Optional injected IPv4 UDP transport (used by NAT/firewall simulator).
    pub custom_v4_transport: Option<Arc<dyn UdpTransport>>,
    /// Optional injected IPv6 UDP transport (used by NAT/firewall simulator).
    pub custom_v6_transport: Option<Arc<dyn UdpTransport>>,
    /// Additional explicitly advertised candidates (e.g., static port forwarding or test endpoints).
    pub extra_candidates: Vec<Candidate>,
    /// Whether to gather real OS LAN/IPv6/WAN interface candidates via `if-addrs`.
    pub gather_system_interfaces: bool,
    /// Short grace period to let direct paths (P0..P3) beat relays (P4..P5) before initiating QUIC.
    pub direct_grace_period: Duration,
    /// How long without RX before a path is declared dead and failed over.
    pub path_timeout: Duration,
    /// Maximum time to wait for initial path + QUIC handshake.
    pub connect_timeout: Duration,
    /// Delay before lazily establishing the P5 TCP/TLS relay tunnel when P0..P4 have not verified yet.
    pub p5_launch_delay: Duration,
    /// Continuous healthy direct-path duration after which an idle P5 TCP/TLS relay tunnel is reclaimed.
    pub p5_reclaim_delay: Duration,
}

impl NodeConfig {
    pub fn new(peer_id: impl Into<String>, signal_addr: SocketAddr) -> Self {
        Self {
            peer_id: peer_id.into(),
            signal_addr,
            server_cert_fp: None,
            probe_v4_addr: None,
            probe_v4_alt_addr: None,
            probe_v6_addr: None,
            udp_v4_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            udp_v6_bind: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)),
            custom_v4_transport: None,
            custom_v6_transport: None,
            extra_candidates: Vec::new(),
            gather_system_interfaces: true,
            direct_grace_period: Duration::from_millis(150),
            path_timeout: Duration::from_secs(3),
            connect_timeout: Duration::from_secs(15),
            p5_launch_delay: Duration::from_millis(400),
            p5_reclaim_delay: Duration::from_secs(10),
        }
    }
}

const CANDIDATE_CACHE_TTL: Duration = Duration::from_secs(25);
/// On Symmetric NATs, sequential external port counters drift as other apps open sockets.
/// Refresh `last_port` with a single 1-RTT probe whenever the cached port is older than 4s.
const SYMMETRIC_PORT_FRESH_TTL: Duration = Duration::from_secs(4);
/// Short retry TTL when a configured IPv4 address probe failed (e.g. lossy high-RTT WAN),
/// preventing a transient startup packet drop from poisoning P3 NAT punching for 25s.
const FAILED_PROBE_CACHE_TTL: Duration = Duration::from_secs(2);

struct CachedCandidates {
    candidates: Vec<Candidate>,
    nat_hint: NatMappingKind,
    probe_succeeded: bool,
    refreshed_at: Instant,
}

impl CachedCandidates {
    fn is_fresh(&self) -> bool {
        let ttl = if self.probe_succeeded {
            CANDIDATE_CACHE_TTL
        } else {
            FAILED_PROBE_CACHE_TTL
        };
        self.refreshed_at.elapsed() < ttl
    }
}

/// Background-refreshed cache of local interface + reflexive UDP candidates and NAT profile.
/// Eliminates the 800–1500ms synchronous candidate-gathering stall on `connect()` and `IncomingSession`,
/// while serializing refreshes so concurrent callers coalesce onto one probe without wasting NAT ports.
struct CandidateCache {
    cfg: NodeConfig,
    mux: Arc<MuxSocket>,
    probe_v4_alt: Option<SocketAddr>,
    state: RwLock<Option<CachedCandidates>>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl CandidateCache {
    fn new(cfg: NodeConfig, mux: Arc<MuxSocket>, probe_v4_alt: Option<SocketAddr>) -> Self {
        Self {
            cfg,
            mux,
            probe_v4_alt,
            state: RwLock::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn has_reflexive_v4(candidates: &[Candidate]) -> bool {
        candidates.iter().any(|c| {
            c.addr.is_ipv4()
                && matches!(
                    c.priority,
                    p2p_proto::priority::PathPriority::UdpNatPunch
                        | p2p_proto::priority::PathPriority::PublicIpv4Direct
                )
        })
    }

    async fn get(&self) -> (Vec<Candidate>, NatMappingKind) {
        let fast_check = self.state.read().as_ref().map(|c| {
            let needs_sym_refresh = c.nat_hint.is_symmetric()
                && self.cfg.probe_v4_addr.is_some()
                && c.refreshed_at.elapsed() >= SYMMETRIC_PORT_FRESH_TTL;
            (c.is_fresh(), needs_sym_refresh, c.candidates.clone(), c.nat_hint)
        });
        if let Some((true, false, candidates, nat_hint)) = fast_check {
            return (candidates, nat_hint);
        }

        let _guard = self.refresh_lock.lock().await;
        let sym_stale = self.state.read().as_ref().map(|c| {
            let needs_sym_refresh = c.nat_hint.is_symmetric()
                && self.cfg.probe_v4_addr.is_some()
                && c.refreshed_at.elapsed() >= SYMMETRIC_PORT_FRESH_TTL;
            (c.is_fresh(), needs_sym_refresh, c.candidates.clone(), c.nat_hint)
        });
        if let Some((true, false, candidates, nat_hint)) = sym_stale {
            return (candidates, nat_hint);
        }
        if let Some((true, true, mut candidates, mut nat_hint)) = sym_stale {
            // Fast 1-RTT single-port refresh so SymmetricSequential gets a fresh last_port right
            // before punching without wasting a full dual-port probe round!
            if let Some(probe_v4) = self.cfg.probe_v4_addr {
                if let Ok(fresh_addr) = self
                    .mux
                    .probe_public_address(probe_v4, Duration::from_millis(450))
                    .await
                {
                    if let NatMappingKind::SymmetricSequential { stride, .. } = nat_hint {
                        nat_hint = NatMappingKind::SymmetricSequential {
                            stride,
                            last_port: fresh_addr.port(),
                        };
                    }
                    let fresh_cand = classify_reflexive_candidate(fresh_addr, &candidates);
                    candidates.retain(|c| {
                        !(c.addr.is_ipv4()
                            && c.priority == p2p_proto::priority::PathPriority::UdpNatPunch)
                    });
                    if !candidates.iter().any(|c| c.addr == fresh_cand.addr) {
                        candidates.push(fresh_cand);
                    }
                    candidates.sort_by_key(|c| c.priority);
                    *self.state.write() = Some(CachedCandidates {
                        candidates: candidates.clone(),
                        nat_hint,
                        probe_succeeded: true,
                        refreshed_at: Instant::now(),
                    });
                    return (candidates, nat_hint);
                }
            }
            return (candidates, nat_hint);
        }

        let (candidates, nat_hint) =
            gather_all_candidates(&self.cfg, &self.mux, self.probe_v4_alt).await;
        let probe_succeeded =
            self.cfg.probe_v4_addr.is_none() || Self::has_reflexive_v4(&candidates);
        *self.state.write() = Some(CachedCandidates {
            candidates: candidates.clone(),
            nat_hint,
            probe_succeeded,
            refreshed_at: Instant::now(),
        });
        (candidates, nat_hint)
    }

    async fn refresh_now(&self) {
        let _guard = self.refresh_lock.lock().await;
        let (candidates, nat_hint) =
            gather_all_candidates(&self.cfg, &self.mux, self.probe_v4_alt).await;
        let probe_succeeded =
            self.cfg.probe_v4_addr.is_none() || Self::has_reflexive_v4(&candidates);
        *self.state.write() = Some(CachedCandidates {
            candidates,
            nat_hint,
            probe_succeeded,
            refreshed_at: Instant::now(),
        });
    }
}

struct PendingIncoming {
    session_id: SessionId,
    from_peer_id: String,
    event_tx: broadcast::Sender<PathEvent>,
    prober_shutdown: watch::Sender<bool>,
}

pub struct P2pNode {
    cfg: NodeConfig,
    candidate_cache: Arc<CandidateCache>,
    identity: SelfSignedIdentity,
    endpoint: Endpoint,
    mux: Arc<MuxSocket>,
    path_manager: Arc<PathManager>,
    signal_tx: mpsc::Sender<SignalMessage>,
    signal_rtt_ms: Arc<AtomicU32>,
    session_shutdowns: Arc<RwLock<HashMap<SessionId, watch::Receiver<bool>>>>,
    pending_connect: Arc<parking_lot::Mutex<Option<oneshot::Sender<Result<SignalMessage>>>>>,
    incoming_rx: tokio::sync::Mutex<mpsc::Receiver<P2pSession>>,
    shutdown_tx: watch::Sender<bool>,
}

impl P2pNode {
    pub async fn start(cfg: NodeConfig) -> Result<Self> {
        let identity = SelfSignedIdentity::generate(&cfg.peer_id)?;
        let path_manager = PathManager::new(cfg.path_timeout);

        let v4_transport: Arc<dyn UdpTransport> = match &cfg.custom_v4_transport {
            Some(t) => Arc::clone(t),
            None => RealUdpTransport::bind(cfg.udp_v4_bind).await?,
        };
        let v6_transport: Option<Arc<dyn UdpTransport>> = match &cfg.custom_v6_transport {
            Some(t) => Some(Arc::clone(t)),
            None => match cfg.udp_v6_bind {
                Some(addr) => match RealUdpTransport::bind(addr).await {
                    Ok(s) => Some(s),
                    Err(err) => {
                        debug!(%addr, %err, "IPv6 UDP bind unavailable; continuing with IPv4");
                        None
                    }
                },
                None => None,
            },
        };

        let mux = MuxSocket::new(v4_transport, v6_transport, Arc::clone(&path_manager))?;

        // Build QUIC server config with mutual TLS (client cert pinned to signaling peer_cert_fp).
        let allowed_client_fps: Arc<RwLock<HashSet<CertFingerprint>>> =
            Arc::new(RwLock::new(HashSet::new()));
        let client_verifier = PinnedClientCertVerifier::new(Arc::clone(&allowed_client_fps));

        let server_tls = build_tls13_server_config(
            &identity,
            Some(client_verifier),
            vec![P2P_ALPN.to_vec()],
        )?;

        let mut mtu_disc = MtuDiscoveryConfig::default();
        // 1320 + 48B RelayHeader + 28B IPv4/UDP = 1396 <= 1400B VPN/TUN/PPPoE MTU across all P0..P5 tiers.
        mtu_disc.upper_bound(SAFE_QUIC_MAX_MTU);

        let mut transport_cfg = TransportConfig::default();
        transport_cfg
            .congestion_controller_factory(Arc::new(build_tuned_bbr_config()))
            .initial_rtt(Duration::from_millis(80))
            .initial_mtu(SAFE_QUIC_MTU)
            .min_mtu(SAFE_QUIC_MTU)
            .mtu_discovery_config(Some(mtu_disc))
            .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
            .keep_alive_interval(Some(Duration::from_secs(2)))
            .max_concurrent_uni_streams(VarInt::from_u32(256))
            .stream_receive_window(VarInt::from_u32(4 * 1024 * 1024))
            .receive_window(VarInt::from_u32(8 * 1024 * 1024))
            .send_window(4 * 1024 * 1024)
            .datagram_receive_buffer_size(Some(2 * 1024 * 1024))
            .datagram_send_buffer_size(2 * 1024 * 1024);

        let mut server_config =
            ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls)?));
        server_config.transport_config(Arc::new(transport_cfg));

        let mut ep_cfg = EndpointConfig::default();
        ep_cfg.grease_quic_bit(false);

        let endpoint = Endpoint::new_with_abstract_socket(
            ep_cfg,
            Some(server_config),
            Arc::clone(&mux) as Arc<dyn quinn::AsyncUdpSocket>,
            Arc::new(quinn::TokioRuntime),
        )?;
        // Explicitly mark MuxSocket owned by EndpointDriver before candidate warm-up starts
        // so probe_public_address never races recv_from against EndpointDriver's reader waker!
        mux.mark_endpoint_attached();

        // Connect to signaling server over TLS 1.3 and register
        let verifier = match cfg.server_cert_fp {
            Some(fp) => PinnedServerCertVerifier::pinned(fp),
            None => PinnedServerCertVerifier::allow_any_self_signed(),
        };
        let sig_tls_cfg =
            build_tls13_client_config(verifier, None, vec![SERVER_CTRL_ALPN.to_vec()])?;
        let connector = TlsConnector::from(Arc::new(sig_tls_cfg));
        let (initial_tls_stream, server_probe_v4_addrs) = connect_and_register_signaling(
            cfg.signal_addr,
            &connector,
            &cfg.peer_id,
            identity.fingerprint,
            cfg.connect_timeout,
        )
        .await?;

        // Derive secondary IPv4 probe endpoint automatically when primary probe_v4_addr is configured,
        // giving zero-config dual-port NAT mapping & stride detection via the server's relay_udp port.
        let probe_v4_alt = cfg.probe_v4_alt_addr.or_else(|| {
            let primary = cfg.probe_v4_addr?;
            server_probe_v4_addrs
                .iter()
                .copied()
                .map(|a| {
                    if a.ip().is_loopback() && !primary.ip().is_loopback() {
                        SocketAddr::new(primary.ip(), a.port())
                    } else {
                        a
                    }
                })
                .find(|&a| a != primary && a.is_ipv4())
        });

        let (signal_tx, mut signal_out_rx) = mpsc::channel::<SignalMessage>(64);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let signal_rtt_ms = Arc::new(AtomicU32::new(40));
        let session_shutdowns: Arc<RwLock<HashMap<SessionId, watch::Receiver<bool>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let pending_connect: Arc<parking_lot::Mutex<Option<oneshot::Sender<Result<SignalMessage>>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let pending_incoming: Arc<RwLock<HashMap<u16, PendingIncoming>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (incoming_tx, incoming_rx) = mpsc::channel::<P2pSession>(16);
        let candidate_cache = Arc::new(CandidateCache::new(
            cfg.clone(),
            Arc::clone(&mux),
            probe_v4_alt,
        ));

        // Background candidate warm-up + periodic refresh (25s) so connect() and IncomingSession
        // get local + reflexive candidates with minimal latency without burning extra NAT ports.
        {
            let cache_bg = Arc::clone(&candidate_cache);
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = shut.wait_for(|v| *v) => return,
                    _ = cache_bg.refresh_now() => {}
                }
                let mut ticker = tokio::time::interval(CANDIDATE_CACHE_TTL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        _ = ticker.tick() => {
                            cache_bg.refresh_now().await;
                        }
                    }
                }
            });
        }

        // Unified resilient signaling supervisor: handles read/write, ongoing heartbeat RTT EWMA,
        // half-open TCP liveness watchdog (50s), fail-fast pending_connect, and automatic reconnect.
        {
            let cfg_clone = cfg.clone();
            let cert_fp = identity.fingerprint;
            let mux_clone = Arc::clone(&mux);
            let pm_clone = Arc::clone(&path_manager);
            let cache_clone = Arc::clone(&candidate_cache);
            let allowed_fps = Arc::clone(&allowed_client_fps);
            let signal_tx_clone = signal_tx.clone();
            let signal_rtt_clone = Arc::clone(&signal_rtt_ms);
            let sess_shuts_clone = Arc::clone(&session_shutdowns);
            let pending_conn = Arc::clone(&pending_connect);
            let pending_inc = Arc::clone(&pending_incoming);
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut active_stream = Some(initial_tls_stream);
                let mut backoff = Duration::from_millis(500);
                let mut has_rtt_sample = false;

                loop {
                    if *shut.borrow() {
                        break;
                    }
                    let tls_stream = match active_stream.take() {
                        Some(s) => s,
                        None => {
                            tokio::select! {
                                _ = shut.wait_for(|v| *v) => break,
                                _ = tokio::time::sleep(backoff) => {}
                            }
                            if *shut.borrow() {
                                break;
                            }
                            match connect_and_register_signaling(
                                cfg_clone.signal_addr,
                                &connector,
                                &cfg_clone.peer_id,
                                cert_fp,
                                cfg_clone.connect_timeout.min(Duration::from_secs(8)),
                            )
                            .await
                            {
                                Ok((s, _)) => {
                                    info!(peer = %cfg_clone.peer_id, "reconnected to signaling server");
                                    backoff = Duration::from_millis(500);
                                    s
                                }
                                Err(err) => {
                                    warn!(peer = %cfg_clone.peer_id, %err, backoff_ms = backoff.as_millis(), "signaling reconnect failed; retrying");
                                    backoff = (backoff * 2).min(Duration::from_secs(10));
                                    continue;
                                }
                            }
                        }
                    };

                    let (mut sig_reader, mut sig_writer) = tokio::io::split(tls_stream);
                    // Send an immediate Heartbeat on connect/reconnect to measure signaling RTT.
                    let mut last_hb_sent = Some(Instant::now());
                    if write_signal_msg(&mut sig_writer, &SignalMessage::Heartbeat)
                        .await
                        .is_err()
                    {
                        if let Some(waiter) = pending_conn.lock().take() {
                            let _ = waiter.send(Err(anyhow!("signaling connection lost")));
                        }
                        continue;
                    }
                    let mut last_rx = Instant::now();
                    let mut hb_ticker = tokio::time::interval(Duration::from_secs(20));
                    hb_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    hb_ticker.tick().await;

                    loop {
                        tokio::select! {
                            _ = shut.changed() => {
                                if *shut.borrow() {
                                    return;
                                }
                            }
                            _ = hb_ticker.tick() => {
                                if last_rx.elapsed() > Duration::from_secs(50) {
                                    warn!(peer = %cfg_clone.peer_id, "signaling heartbeat watchdog expired; reconnecting");
                                    break;
                                }
                                last_hb_sent = Some(Instant::now());
                                if write_signal_msg(&mut sig_writer, &SignalMessage::Heartbeat)
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            out_msg = signal_out_rx.recv() => {
                                let Some(out_msg) = out_msg else {
                                    return;
                                };
                                if matches!(out_msg, SignalMessage::Heartbeat) {
                                    last_hb_sent = Some(Instant::now());
                                }
                                if write_signal_msg(&mut sig_writer, &out_msg).await.is_err() {
                                    break;
                                }
                            }
                            res = read_signal_msg(&mut sig_reader) => {
                                let Ok(msg) = res else {
                                    debug!(peer = %cfg_clone.peer_id, "signaling stream closed; will reconnect");
                                    break;
                                };
                                last_rx = Instant::now();
                                match msg {
                                    SignalMessage::IncomingSession {
                                        session_id,
                                        from_peer_id,
                                        peer_cert_fp,
                                        session_key_hex,
                                        peer_candidates,
                                        relay_grant,
                                        peer_nat_hint,
                                        responder_punch_delay_ms,
                                    } => {
                                        let Ok(session_key) = SessionKey::from_hex(&session_key_hex) else {
                                            continue;
                                        };
                                        let Ok(relay_rt) = relay_runtime_from_grant(&relay_grant) else {
                                            continue;
                                        };
                                        let cfg_t = cfg_clone.clone();
                                        let mux_t = Arc::clone(&mux_clone);
                                        let pm_t = Arc::clone(&pm_clone);
                                        let cache_t = Arc::clone(&cache_clone);
                                        let allowed_t = Arc::clone(&allowed_fps);
                                        let sig_tx_t = signal_tx_clone.clone();
                                        let rtt_t = Arc::clone(&signal_rtt_clone);
                                        let sh_t = Arc::clone(&sess_shuts_clone);
                                        let pinc_t = Arc::clone(&pending_inc);
                                        tokio::spawn(async move {
                                            let (local_cands, local_nat) = cache_t.get().await;
                                            allowed_t.write().insert(peer_cert_fp);

                                            let reg = pm_t.register_session(
                                                session_id,
                                                session_key,
                                                false,
                                                local_nat,
                                                peer_nat_hint,
                                                &peer_candidates,
                                                &local_cands,
                                                relay_rt,
                                            );
                                            let (p_shut_tx, p_shut_rx) = watch::channel(false);
                                            sh_t.write().insert(session_id, p_shut_rx.clone());
                                            pinc_t.write().insert(
                                                reg.virtual_addr.port(),
                                                PendingIncoming {
                                                    session_id,
                                                    from_peer_id,
                                                    event_tx: reg.event_tx,
                                                    prober_shutdown: p_shut_tx,
                                                },
                                            );

                                            // Reply SessionAccept first, then delay Responder by server-computed
                                            // half-RTT compensation so Initiator and Responder fire simultaneously!
                                            let _ = sig_tx_t
                                                .send(SignalMessage::SessionAccept {
                                                    session_id,
                                                    candidates: local_cands,
                                                    nat_hint: local_nat,
                                                })
                                                .await;

                                            spawn_session_prober(
                                                Arc::clone(&mux_t),
                                                Arc::clone(&pm_t),
                                                session_id,
                                                relay_grant.relay_tls_cert_fp.or(cfg_t.server_cert_fp),
                                                Duration::from_millis(responder_punch_delay_ms as u64),
                                                cfg_t.p5_launch_delay,
                                                cfg_t.p5_reclaim_delay,
                                                sig_tx_t,
                                                rtt_t.load(Ordering::Relaxed),
                                                reg.probe_wakeup,
                                                p_shut_rx,
                                            );
                                        });
                                    }
                                    SignalMessage::SessionReady { .. } | SignalMessage::Error { .. } => {
                                        if let Some(waiter) = pending_conn.lock().take() {
                                            let _ = waiter.send(Ok(msg));
                                        }
                                    }
                                    SignalMessage::CandidateTrickle {
                                        session_id,
                                        candidate,
                                        nat_hint,
                                    } => {
                                        pm_clone.add_trickle_candidate(session_id, candidate, nat_hint);
                                    }
                                    SignalMessage::PunchSync {
                                        session_id,
                                        round,
                                        mode,
                                        delay_ms,
                                    } => {
                                        match mode {
                                            PunchSyncMode::Birthday {
                                                cone_addr,
                                                sym_sockets,
                                                ..
                                            } => {
                                                if let Some(sess_shut) =
                                                    sess_shuts_clone.read().get(&session_id).cloned()
                                                {
                                                    debug!(?session_id, round, %cone_addr, sym_sockets, delay_ms, "received Birthday PunchSync");
                                                    let mux_b = Arc::clone(&mux_clone);
                                                    let pm_b = Arc::clone(&pm_clone);
                                                    tokio::spawn(async move {
                                                        if delay_ms > 0 {
                                                            tokio::time::sleep(Duration::from_millis(delay_ms as u64)).await;
                                                        }
                                                        spawn_symmetric_birthday_round(
                                                            mux_b,
                                                            pm_b,
                                                            session_id,
                                                            cone_addr,
                                                            sym_sockets,
                                                            sess_shut,
                                                        );
                                                    });
                                                }
                                            }
                                        }
                                    }
                                    SignalMessage::HeartbeatAck => {
                                        if let Some(sent_at) = last_hb_sent.take() {
                                            let sample = sent_at.elapsed().as_millis().min(2000) as u32;
                                            let smoothed = if has_rtt_sample {
                                                let prev = signal_rtt_clone.load(Ordering::Relaxed);
                                                (prev.saturating_mul(3) + sample) / 4
                                            } else {
                                                has_rtt_sample = true;
                                                sample
                                            };
                                            signal_rtt_clone.store(smoothed, Ordering::Relaxed);
                                            debug!(sample_ms = sample, smoothed_ms = smoothed, "measured client signaling RTT");
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }

                    // Connection broke: fail any in-flight connect() waiter immediately rather than timing out.
                    if let Some(waiter) = pending_conn.lock().take() {
                        let _ = waiter.send(Err(anyhow!("signaling connection lost")));
                    }
                }
            });
        }

        // QUIC incoming accept loop (Responder side)
        {
            let ep = endpoint.clone();
            let pm = Arc::clone(&path_manager);
            let mux_acc = Arc::clone(&mux);
            let sh_acc = Arc::clone(&session_shutdowns);
            let pending_inc = Arc::clone(&pending_incoming);
            let mut shut = shutdown_rx;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        incoming = ep.accept() => {
                            let Some(incoming) = incoming else { break; };
                            let remote_vaddr = incoming.remote_address();
                            let meta = pending_inc.write().remove(&remote_vaddr.port());
                            let Some(meta) = meta else {
                                warn!(%remote_vaddr, "unexpected QUIC connection from unregistered virtual addr");
                                continue;
                            };
                            let pm_c = Arc::clone(&pm);
                            let mux_c = Arc::clone(&mux_acc);
                            let sh_c = Arc::clone(&sh_acc);
                            let inc_tx = incoming_tx.clone();
                            tokio::spawn(async move {
                                match incoming.await {
                                    Ok(conn) => {
                                        pm_c.mark_quic_established(meta.session_id);
                                        let sess = P2pSession {
                                            session_id: meta.session_id,
                                            peer_id: meta.from_peer_id,
                                            connection: conn,
                                            mux: mux_c,
                                            path_manager: pm_c,
                                            session_shutdowns: sh_c,
                                            event_tx: meta.event_tx,
                                            prober_shutdown: meta.prober_shutdown,
                                        };
                                        let _ = inc_tx.send(sess).await;
                                    }
                                    Err(err) => {
                                        warn!(session = ?meta.session_id, %err, "incoming QUIC handshake failed");
                                        let _ = meta.prober_shutdown.send(true);
                                        sh_c.write().remove(&meta.session_id);
                                        mux_c.detach_session_direct_transport(meta.session_id);
                                        pm_c.unregister_session(meta.session_id);
                                    }
                                }
                            });
                        }
                    }
                }
            });
        }

        Ok(Self {
            cfg,
            candidate_cache,
            identity,
            endpoint,
            mux,
            path_manager,
            signal_tx,
            signal_rtt_ms,
            session_shutdowns,
            pending_connect,
            incoming_rx: tokio::sync::Mutex::new(incoming_rx),
            shutdown_tx,
        })
    }

    pub fn peer_id(&self) -> &str {
        &self.cfg.peer_id
    }

    pub fn cert_fingerprint(&self) -> CertFingerprint {
        self.identity.fingerprint
    }

    pub fn local_v4_addr(&self) -> SocketAddr {
        self.mux.v4_local_addr()
    }

    pub fn local_v6_addr(&self) -> Option<SocketAddr> {
        self.mux.v6_local_addr()
    }

    /// Accepts the next incoming P2P QUIC session (Responder role).
    pub async fn accept(&self) -> Result<P2pSession> {
        let mut rx = self.incoming_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("P2pNode incoming session channel closed"))
    }

    /// Maximum UDP GSO transmit segments exposed by this node's underlying `MuxSocket`.
    pub fn max_transmit_segments(&self) -> usize {
        use quinn::AsyncUdpSocket;
        self.mux.max_transmit_segments()
    }

    /// Connects to `target_peer_id` using parallel P0..P5 multi-path probing + QUIC TLS 1.3 (Initiator role).
    pub async fn connect(&self, target_peer_id: &str) -> Result<P2pSession> {
        let (local_cands, local_nat) = self.candidate_cache.get().await;
        debug!(peer = %self.cfg.peer_id, ?local_nat, count = local_cands.len(), cands = ?local_cands, "gathered candidates");

        let (tx, rx) = oneshot::channel();
        *self.pending_connect.lock() = Some(tx);

        self.signal_tx
            .send(SignalMessage::ConnectRequest {
                target_peer_id: target_peer_id.to_string(),
                candidates: local_cands.clone(),
                nat_hint: local_nat,
            })
            .await
            .map_err(|_| anyhow!("signaling channel closed"))?;

        let ready_msg = tokio::time::timeout(self.cfg.connect_timeout, rx)
            .await
            .map_err(|_| anyhow!("timed out waiting for signaling SessionReady"))??
            ?;

        let (
            session_id,
            peer_id,
            peer_cert_fp,
            session_key_hex,
            peer_candidates,
            relay_grant,
            punch_start_delay_ms,
            peer_nat_hint,
        ) = match ready_msg {
            SignalMessage::SessionReady {
                session_id,
                peer_id,
                peer_cert_fp,
                session_key_hex,
                peer_candidates,
                relay_grant,
                punch_start_delay_ms,
                peer_nat_hint,
            } => (
                session_id,
                peer_id,
                peer_cert_fp,
                session_key_hex,
                peer_candidates,
                relay_grant,
                punch_start_delay_ms,
                peer_nat_hint,
            ),
            SignalMessage::Error { code, message } => {
                anyhow::bail!("signaling error ({code}): {message}");
            }
            other => anyhow::bail!("unexpected signaling response: {other:?}"),
        };

        let session_key = SessionKey::from_hex(&session_key_hex)?;
        let relay_rt = relay_runtime_from_grant(&relay_grant)?;

        let reg = self.path_manager.register_session(
            session_id,
            session_key,
            true,
            local_nat,
            peer_nat_hint,
            &peer_candidates,
            &local_cands,
            relay_rt,
        );
        let virtual_addr = reg.virtual_addr;
        let ready_notify = reg.ready_notify;
        let direct_ready_notify = reg.direct_ready_notify;
        let event_tx = reg.event_tx;

        let (prober_shutdown, prober_shut_rx) = watch::channel(false);
        self.session_shutdowns
            .write()
            .insert(session_id, prober_shut_rx.clone());
        spawn_session_prober(
            Arc::clone(&self.mux),
            Arc::clone(&self.path_manager),
            session_id,
            relay_grant.relay_tls_cert_fp.or(self.cfg.server_cert_fp),
            Duration::from_millis(punch_start_delay_ms as u64),
            self.cfg.p5_launch_delay,
            self.cfg.p5_reclaim_delay,
            self.signal_tx.clone(),
            self.signal_rtt_ms.load(Ordering::Relaxed),
            reg.probe_wakeup,
            prober_shut_rx,
        );

        // Wait for initial usable path:
        // - Returns immediately if a direct path (P0..P3) verifies.
        // - If only a relay path (P4/P5) verifies first, wait up to `direct_grace_period`
        //   for a direct path to finish before initiating QUIC over relay (and upgrading live later).
        let wait_deadline = tokio::time::Instant::now() + self.cfg.connect_timeout;
        loop {
            // Register notified futures BEFORE checking state to eliminate lost-wakeup races.
            let direct_fut = direct_ready_notify.notified();
            let any_fut = ready_notify.notified();
            tokio::pin!(direct_fut);
            tokio::pin!(any_fut);
            direct_fut.as_mut().enable();
            any_fut.as_mut().enable();

            if self.path_manager.has_verified_direct(session_id) {
                break;
            }
            if self.path_manager.has_any_verified(session_id) {
                let _ = tokio::time::timeout(self.cfg.direct_grace_period, direct_fut).await;
                break;
            }
            let remaining = wait_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                let _ = prober_shutdown.send(true);
                self.session_shutdowns.write().remove(&session_id);
                self.mux.detach_session_direct_transport(session_id);
                self.path_manager.unregister_session(session_id);
                anyhow::bail!("no reachable P0..P5 path verified within connect_timeout");
            }
            let _ = tokio::time::timeout(remaining.min(Duration::from_millis(100)), any_fut).await;
        }

        // Build per-peer QUIC ClientConfig with strict TLS 1.3 + mTLS certificate fingerprint pinning!
        let client_tls = build_tls13_client_config(
            PinnedServerCertVerifier::pinned(peer_cert_fp),
            Some(&self.identity),
            vec![P2P_ALPN.to_vec()],
        )?;

        let mut mtu_disc = MtuDiscoveryConfig::default();
        // 1320 + 48B RelayHeader + 28B IPv4/UDP = 1396 <= 1400B VPN/TUN/PPPoE MTU across all P0..P5 tiers.
        mtu_disc.upper_bound(SAFE_QUIC_MAX_MTU);

        // Seed Quinn's initial_rtt directly from our verified PunchPing/PunchPong RTT measurement!
        let measured_initial_rtt = self
            .path_manager
            .active_path_snapshot(session_id)
            .and_then(|p| p.rtt_ms)
            .filter(|r| *r > 0.0 && r.is_finite())
            .map(|r| Duration::from_millis((r.round() as u64).clamp(20, 400)))
            .unwrap_or(Duration::from_millis(80));

        let bbr_factory = Arc::new(PathAwareBbrFactory::new(Arc::clone(&reg.migration_epoch)));
        let mut transport_cfg = TransportConfig::default();
        transport_cfg
            .congestion_controller_factory(bbr_factory)
            .initial_rtt(measured_initial_rtt)
            .initial_mtu(SAFE_QUIC_MTU)
            .min_mtu(SAFE_QUIC_MTU)
            .mtu_discovery_config(Some(mtu_disc))
            .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
            .keep_alive_interval(Some(Duration::from_secs(2)))
            .max_concurrent_uni_streams(VarInt::from_u32(256))
            .stream_receive_window(VarInt::from_u32(4 * 1024 * 1024))
            .receive_window(VarInt::from_u32(8 * 1024 * 1024))
            .send_window(4 * 1024 * 1024)
            .datagram_receive_buffer_size(Some(2 * 1024 * 1024))
            .datagram_send_buffer_size(2 * 1024 * 1024);

        let mut client_config =
            ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls)?));
        client_config.transport_config(Arc::new(transport_cfg));

        let connecting = self
            .endpoint
            .connect_with(client_config, virtual_addr, "p2p-peer")?;

        let connection = match tokio::time::timeout(self.cfg.connect_timeout, connecting).await {
            Ok(Ok(conn)) => {
                self.path_manager.mark_quic_established(session_id);
                conn
            }
            Ok(Err(err)) => {
                let _ = prober_shutdown.send(true);
                self.session_shutdowns.write().remove(&session_id);
                self.mux.detach_session_direct_transport(session_id);
                self.path_manager.unregister_session(session_id);
                return Err(err.into());
            }
            Err(_) => {
                let _ = prober_shutdown.send(true);
                self.session_shutdowns.write().remove(&session_id);
                self.mux.detach_session_direct_transport(session_id);
                self.path_manager.unregister_session(session_id);
                anyhow::bail!("QUIC handshake timed out");
            }
        };

        Ok(P2pSession {
            session_id,
            peer_id,
            connection,
            mux: Arc::clone(&self.mux),
            path_manager: Arc::clone(&self.path_manager),
            session_shutdowns: Arc::clone(&self.session_shutdowns),
            event_tx,
            prober_shutdown,
        })
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.mux.shutdown();
        self.endpoint.close(0u32.into(), b"node shutdown");
    }
}

impl Drop for P2pNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Active end-to-end encrypted QUIC P2P session with transparent P0..P5 multi-path routing.
pub struct P2pSession {
    session_id: SessionId,
    peer_id: String,
    connection: Connection,
    mux: Arc<MuxSocket>,
    path_manager: Arc<PathManager>,
    session_shutdowns: Arc<RwLock<HashMap<SessionId, watch::Receiver<bool>>>>,
    event_tx: broadcast::Sender<PathEvent>,
    prober_shutdown: watch::Sender<bool>,
}

impl P2pSession {
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream)> {
        Ok(self.connection.open_bi().await?)
    }

    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream)> {
        Ok(self.connection.accept_bi().await?)
    }

    pub async fn open_uni(&self) -> Result<SendStream> {
        Ok(self.connection.open_uni().await?)
    }

    pub async fn accept_uni(&self) -> Result<RecvStream> {
        Ok(self.connection.accept_uni().await?)
    }

    /// Sends an unreliable low-latency QUIC Datagram (RFC 9221 — ideal for video/audio frames).
    pub fn send_datagram(&self, data: Bytes) -> Result<()> {
        self.connection.send_datagram(data)?;
        Ok(())
    }

    /// Receives an unreliable low-latency QUIC Datagram (RFC 9221).
    pub async fn read_datagram(&self) -> Result<Bytes> {
        Ok(self.connection.read_datagram().await?)
    }

    pub fn active_path(&self) -> Option<PathSnapshot> {
        self.path_manager.active_path_snapshot(self.session_id)
    }

    pub fn all_paths(&self) -> Vec<PathSnapshot> {
        self.path_manager.all_path_snapshots(self.session_id)
    }

    pub fn subscribe_path_events(&self) -> broadcast::Receiver<PathEvent> {
        self.event_tx.subscribe()
    }

    /// Number of cross-tier / RTT-jump migrations signaled to Quinn for this session.
    pub fn migration_epoch(&self) -> u64 {
        self.path_manager.migration_epoch(self.session_id)
    }

    /// Current remote virtual SocketAddr observed by Quinn (changes IP on Responder migrations).
    pub fn remote_virtual_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// Returns verified TLS 1.3 handshake details (protocol version, ALPN, peer Ed25519 cert fingerprint).
    pub fn tls_info(&self) -> TlsSessionInfo {
        let (alpn, server_name) = self
            .connection
            .handshake_data()
            .and_then(|d| d.downcast::<HandshakeData>().ok())
            .map(|h| {
                (
                    h.protocol.map(|p| String::from_utf8_lossy(&p).into_owned()),
                    h.server_name,
                )
            })
            .unwrap_or((None, None));

        let peer_cert_fp = self
            .connection
            .peer_identity()
            .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
            .and_then(|certs| certs.first().map(|c| CertFingerprint::from_der(c.as_ref())));

        TlsSessionInfo {
            tls_version: "TLSv1.3",
            alpn,
            server_name,
            peer_cert_fp,
        }
    }

    /// Maximum single QUIC Datagram payload currently permitted by the connection.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.connection.max_datagram_size()
    }

    pub fn close(&self) {
        let _ = self.prober_shutdown.send(true);
        self.mux.send_path_close(self.session_id);
        self.connection.close(0u32.into(), b"session closed");
        self.session_shutdowns.write().remove(&self.session_id);
        self.mux.detach_session_direct_transport(self.session_id);
        self.path_manager.unregister_session(self.session_id);
    }
}

impl Drop for P2pSession {
    fn drop(&mut self) {
        let _ = self.prober_shutdown.send(true);
        self.session_shutdowns.write().remove(&self.session_id);
        self.mux.detach_session_direct_transport(self.session_id);
        self.path_manager.unregister_session(self.session_id);
    }
}

async fn connect_and_register_signaling(
    signal_addr: SocketAddr,
    connector: &TlsConnector,
    peer_id: &str,
    cert_fp: CertFingerprint,
    sig_timeout: Duration,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Vec<SocketAddr>)> {
    let tcp = tokio::time::timeout(sig_timeout, TcpStream::connect(signal_addr))
        .await
        .map_err(|_| {
            anyhow!("TCP connect to signaling {signal_addr} timed out after {sig_timeout:?}")
        })?
        .with_context(|| format!("connect signaling {signal_addr}"))?;
    let _ = tcp.set_nodelay(true);
    let mut tls_stream = tokio::time::timeout(
        sig_timeout,
        connector.connect(ServerName::try_from("p2p-server").unwrap(), tcp),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "TLS 1.3 handshake with signaling {signal_addr} timed out after {sig_timeout:?} (check server status, firewall, or local VPN/Clash TUN proxy)"
        )
    })?
    .with_context(|| format!("TLS 1.3 handshake with signaling {signal_addr} failed"))?;

    tokio::time::timeout(
        sig_timeout,
        write_signal_msg(
            &mut tls_stream,
            &SignalMessage::Register {
                peer_id: peer_id.to_string(),
                cert_fp,
            },
        ),
    )
    .await
    .map_err(|_| anyhow!("sending Register to signaling timed out"))??;

    let reg_reply = tokio::time::timeout(sig_timeout, read_signal_msg(&mut tls_stream))
        .await
        .map_err(|_| anyhow!("waiting for Registered reply from signaling timed out"))??;
    let server_probe_v4_addrs = match reg_reply {
        SignalMessage::Registered {
            peer_id,
            observed_ip,
            probe_v4_addrs,
            ..
        } => {
            info!(
                %peer_id,
                %observed_ip,
                ?probe_v4_addrs,
                fp = %cert_fp,
                "registered with signaling server"
            );
            probe_v4_addrs
        }
        other => anyhow::bail!("unexpected register response: {other:?}"),
    };
    Ok((tls_stream, server_probe_v4_addrs))
}

fn relay_runtime_from_grant(grant: &RelayGrant) -> Result<RelayRuntime> {
    Ok(RelayRuntime {
        role: grant.role,
        auth_tag: grant.auth_tag()?,
        expires_unix_sec: grant.expires_unix_sec,
        relay_udp_addr: grant.relay_udp_addr,
        relay_tcp_addr: grant.relay_tcp_addr,
        udp_bound: false,
        tcp_bound: false,
        tcp_tx: None,
    })
}

async fn gather_all_candidates(
    cfg: &NodeConfig,
    mux: &MuxSocket,
    probe_v4_alt: Option<SocketAddr>,
) -> (Vec<Candidate>, NatMappingKind) {
    let mut cands = Vec::new();
    if cfg.gather_system_interfaces {
        cands.extend(gather_local_candidates(
            Some(mux.v4_local_addr().port()),
            mux.v6_local_addr().map(|a| a.port()),
        ));
    }
    cands.extend(cfg.extra_candidates.iter().cloned());

    // Probe IPv4 (dual-port with parallel secondary fallback) and IPv6 concurrently.
    let v4_fut = async {
        if let Some(probe_v4) = cfg.probe_v4_addr {
            mux.probe_dual_port_v4(probe_v4, probe_v4_alt, Duration::from_millis(1200))
                .await
        } else {
            (None, NatMappingKind::Unknown)
        }
    };
    let v6_fut = async {
        if let Some(probe_v6) = cfg.probe_v6_addr {
            mux.probe_public_address(probe_v6, Duration::from_millis(1000))
                .await
                .ok()
        } else {
            None
        }
    };
    let ((obs_v4, nat_hint), obs_v6) = tokio::join!(v4_fut, v6_fut);

    if let Some(addr) = obs_v4 {
        let cand = classify_reflexive_candidate(addr, &cands);
        if !cands.iter().any(|c| c.addr == cand.addr) {
            cands.push(cand);
        }
    }
    if let Some(addr) = obs_v6 {
        let cand = classify_reflexive_candidate(addr, &cands);
        if !cands.iter().any(|c| c.addr == cand.addr) {
            cands.push(cand);
        }
    }

    cands.sort_by_key(|c| c.priority);
    (cands, nat_hint)
}
