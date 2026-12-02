use crate::candidates::{classify_reflexive_candidate, gather_local_candidates};
use crate::mux_socket::MuxSocket;
use crate::path_manager::{PathEvent, PathManager, PathSnapshot, RelayRuntime};
use crate::prober::spawn_session_prober;
use crate::transport::{RealUdpTransport, UdpTransport};
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use p2p_proto::crypto::{CertFingerprint, SessionId, SessionKey};
use p2p_proto::priority::Candidate;
use p2p_proto::signaling::{read_signal_msg, write_signal_msg, RelayGrant, SignalMessage};
use p2p_proto::tls::{
    build_tls13_client_config, build_tls13_server_config, PinnedClientCertVerifier,
    PinnedServerCertVerifier, SelfSignedIdentity,
};
use p2p_proto::SAFE_QUIC_MTU;
use parking_lot::RwLock;
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn::congestion::BbrConfig;
use quinn::{ClientConfig, Connection, Endpoint, EndpointConfig, MtuDiscoveryConfig, RecvStream, SendStream, ServerConfig, TransportConfig, VarInt};
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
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
    /// Server UDP address-probe endpoint (IPv4).
    pub probe_v4_addr: Option<SocketAddr>,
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
}

impl NodeConfig {
    pub fn new(peer_id: impl Into<String>, signal_addr: SocketAddr) -> Self {
        Self {
            peer_id: peer_id.into(),
            signal_addr,
            server_cert_fp: None,
            probe_v4_addr: None,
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
        }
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
    identity: SelfSignedIdentity,
    endpoint: Endpoint,
    mux: Arc<MuxSocket>,
    path_manager: Arc<PathManager>,
    signal_tx: mpsc::Sender<SignalMessage>,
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
        // 1350 + 48B RelayHeader = 1398 <= MAX_DATAGRAM_PAYLOAD (1400), safe across all P0..P5 tiers.
        mtu_disc.upper_bound(1350);

        let mut transport_cfg = TransportConfig::default();
        transport_cfg
            .congestion_controller_factory(Arc::new(BbrConfig::default()))
            .initial_mtu(SAFE_QUIC_MTU)
            .min_mtu(SAFE_QUIC_MTU)
            .mtu_discovery_config(Some(mtu_disc))
            .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
            .keep_alive_interval(Some(Duration::from_secs(5)))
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

        // Connect to signaling server over TLS
        let verifier = match cfg.server_cert_fp {
            Some(fp) => PinnedServerCertVerifier::pinned(fp),
            None => PinnedServerCertVerifier::allow_any_self_signed(),
        };
        let sig_tls_cfg =
            build_tls13_client_config(verifier, None, vec![SERVER_CTRL_ALPN.to_vec()])?;
        let connector = TlsConnector::from(Arc::new(sig_tls_cfg));
        let sig_timeout = cfg.connect_timeout;
        let tcp = tokio::time::timeout(sig_timeout, TcpStream::connect(cfg.signal_addr))
            .await
            .map_err(|_| anyhow!("TCP connect to signaling {} timed out after {:?}", cfg.signal_addr, sig_timeout))?
            .with_context(|| format!("connect signaling {}", cfg.signal_addr))?;
        let _ = tcp.set_nodelay(true);
        let tls_stream = tokio::time::timeout(
            sig_timeout,
            connector.connect(ServerName::try_from("p2p-server").unwrap(), tcp),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "TLS 1.3 handshake with signaling {} timed out after {:?} (check server status, firewall, or local VPN/Clash TUN proxy)",
                cfg.signal_addr,
                sig_timeout
            )
        })?
        .with_context(|| format!("TLS 1.3 handshake with signaling {} failed", cfg.signal_addr))?;
        let (mut sig_reader, mut sig_writer) = tokio::io::split(tls_stream);

        // Register peer
        tokio::time::timeout(
            sig_timeout,
            write_signal_msg(
                &mut sig_writer,
                &SignalMessage::Register {
                    peer_id: cfg.peer_id.clone(),
                    cert_fp: identity.fingerprint,
                },
            ),
        )
        .await
        .map_err(|_| anyhow!("sending Register to signaling timed out"))??;
        let reg_reply = tokio::time::timeout(sig_timeout, read_signal_msg(&mut sig_reader))
            .await
            .map_err(|_| anyhow!("waiting for Registered reply from signaling timed out"))??;
        match reg_reply {
            SignalMessage::Registered {
                peer_id,
                observed_ip,
            } => {
                info!(%peer_id, %observed_ip, fp = %identity.fingerprint, "registered with signaling server");
            }
            other => anyhow::bail!("unexpected register response: {other:?}"),
        }

        let (signal_tx, mut signal_out_rx) = mpsc::channel::<SignalMessage>(64);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let pending_connect: Arc<parking_lot::Mutex<Option<oneshot::Sender<Result<SignalMessage>>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let pending_incoming: Arc<RwLock<HashMap<SocketAddr, PendingIncoming>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (incoming_tx, incoming_rx) = mpsc::channel::<P2pSession>(16);

        // Signaling writer pump
        {
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        msg = signal_out_rx.recv() => {
                            let Some(msg) = msg else { break; };
                            if write_signal_msg(&mut sig_writer, &msg).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }

        // Signaling reader pump
        {
            let cfg_clone = cfg.clone();
            let mux_clone = Arc::clone(&mux);
            let pm_clone = Arc::clone(&path_manager);
            let allowed_fps = Arc::clone(&allowed_client_fps);
            let signal_tx_clone = signal_tx.clone();
            let pending_conn = Arc::clone(&pending_connect);
            let pending_inc = Arc::clone(&pending_incoming);
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        res = read_signal_msg(&mut sig_reader) => {
                            let Ok(msg) = res else { break; };
                            match msg {
                                SignalMessage::IncomingSession {
                                    session_id,
                                    from_peer_id,
                                    peer_cert_fp,
                                    session_key_hex,
                                    peer_candidates,
                                    relay_grant,
                                } => {
                                    let Ok(session_key) = SessionKey::from_hex(&session_key_hex) else {
                                        continue;
                                    };
                                    let Ok(relay_rt) = relay_runtime_from_grant(&relay_grant) else {
                                        continue;
                                    };
                                    let local_cands = gather_all_candidates(&cfg_clone, &mux_clone).await;
                                    allowed_fps.write().insert(peer_cert_fp);

                                    let (virtual_addr, _, _, event_tx) = pm_clone.register_session(
                                        session_id,
                                        session_key,
                                        &peer_candidates,
                                        &local_cands,
                                        relay_rt,
                                    );
                                    let (p_shut_tx, p_shut_rx) = watch::channel(false);
                                    pending_inc.write().insert(
                                        virtual_addr,
                                        PendingIncoming {
                                            session_id,
                                            from_peer_id,
                                            event_tx,
                                            prober_shutdown: p_shut_tx,
                                        },
                                    );

                                    // Reply SessionAccept first so Initiator starts simultaneously
                                    let _ = signal_tx_clone
                                        .send(SignalMessage::SessionAccept {
                                            session_id,
                                            candidates: local_cands,
                                        })
                                        .await;

                                    // Start parallel P0..P5 probing immediately!
                                    spawn_session_prober(
                                        Arc::clone(&mux_clone),
                                        Arc::clone(&pm_clone),
                                        session_id,
                                        relay_grant.relay_tls_cert_fp.or(cfg_clone.server_cert_fp),
                                        Duration::ZERO,
                                        p_shut_rx,
                                    );
                                }
                                SignalMessage::SessionReady { .. } | SignalMessage::Error { .. } => {
                                    if let Some(waiter) = pending_conn.lock().take() {
                                        let _ = waiter.send(Ok(msg));
                                    }
                                }
                                SignalMessage::CandidateTrickle {
                                    session_id,
                                    candidate,
                                } => {
                                    pm_clone.add_trickle_candidate(session_id, candidate);
                                }
                                SignalMessage::HeartbeatAck => {}
                                _ => {}
                            }
                        }
                    }
                }
            });
        }

        // QUIC incoming accept loop (Responder side)
        {
            let ep = endpoint.clone();
            let pm = Arc::clone(&path_manager);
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
                            let meta = pending_inc.write().remove(&remote_vaddr);
                            let Some(meta) = meta else {
                                warn!(%remote_vaddr, "unexpected QUIC connection from unregistered virtual addr");
                                continue;
                            };
                            let pm_c = Arc::clone(&pm);
                            let inc_tx = incoming_tx.clone();
                            tokio::spawn(async move {
                                match incoming.await {
                                    Ok(conn) => {
                                        let sess = P2pSession {
                                            session_id: meta.session_id,
                                            peer_id: meta.from_peer_id,
                                            connection: conn,
                                            path_manager: pm_c,
                                            event_tx: meta.event_tx,
                                            prober_shutdown: meta.prober_shutdown,
                                        };
                                        let _ = inc_tx.send(sess).await;
                                    }
                                    Err(err) => {
                                        warn!(session = ?meta.session_id, %err, "incoming QUIC handshake failed");
                                        let _ = meta.prober_shutdown.send(true);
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
            identity,
            endpoint,
            mux,
            path_manager,
            signal_tx,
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

    /// Connects to `target_peer_id` using parallel P0..P5 multi-path probing + QUIC TLS 1.3 (Initiator role).
    pub async fn connect(&self, target_peer_id: &str) -> Result<P2pSession> {
        let local_cands = gather_all_candidates(&self.cfg, &self.mux).await;
        debug!(peer = %self.cfg.peer_id, count = local_cands.len(), cands = ?local_cands, "gathered candidates");

        let (tx, rx) = oneshot::channel();
        *self.pending_connect.lock() = Some(tx);

        self.signal_tx
            .send(SignalMessage::ConnectRequest {
                target_peer_id: target_peer_id.to_string(),
                candidates: local_cands.clone(),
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
        ) = match ready_msg {
            SignalMessage::SessionReady {
                session_id,
                peer_id,
                peer_cert_fp,
                session_key_hex,
                peer_candidates,
                relay_grant,
                punch_start_delay_ms,
            } => (
                session_id,
                peer_id,
                peer_cert_fp,
                session_key_hex,
                peer_candidates,
                relay_grant,
                punch_start_delay_ms,
            ),
            SignalMessage::Error { code, message } => {
                anyhow::bail!("signaling error ({code}): {message}");
            }
            other => anyhow::bail!("unexpected signaling response: {other:?}"),
        };

        let session_key = SessionKey::from_hex(&session_key_hex)?;
        let relay_rt = relay_runtime_from_grant(&relay_grant)?;

        let (virtual_addr, ready_notify, direct_ready_notify, event_tx) = self
            .path_manager
            .register_session(
                session_id,
                session_key,
                &peer_candidates,
                &local_cands,
                relay_rt,
            );

        let (prober_shutdown, prober_shut_rx) = watch::channel(false);
        spawn_session_prober(
            Arc::clone(&self.mux),
            Arc::clone(&self.path_manager),
            session_id,
            relay_grant.relay_tls_cert_fp.or(self.cfg.server_cert_fp),
            Duration::from_millis(punch_start_delay_ms as u64),
            prober_shut_rx,
        );

        // Wait for initial usable path:
        // - Returns immediately if a direct path (P0..P3) verifies.
        // - If only a relay path (P4/P5) verifies first, wait up to `direct_grace_period`
        //   for a direct path to finish before initiating QUIC over relay (and upgrading live later).
        let wait_deadline = tokio::time::Instant::now() + self.cfg.connect_timeout;
        loop {
            if self.path_manager.has_verified_direct(session_id) {
                break;
            }
            if self.path_manager.has_any_verified(session_id) {
                let _ = tokio::time::timeout(
                    self.cfg.direct_grace_period,
                    direct_ready_notify.notified(),
                )
                .await;
                break;
            }
            let remaining = wait_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                let _ = prober_shutdown.send(true);
                self.path_manager.unregister_session(session_id);
                anyhow::bail!("no reachable P0..P5 path verified within connect_timeout");
            }
            let _ = tokio::time::timeout(remaining.min(Duration::from_millis(100)), ready_notify.notified()).await;
        }

        // Build per-peer QUIC ClientConfig with strict TLS 1.3 + mTLS certificate fingerprint pinning!
        let client_tls = build_tls13_client_config(
            PinnedServerCertVerifier::pinned(peer_cert_fp),
            Some(&self.identity),
            vec![P2P_ALPN.to_vec()],
        )?;

        let mut mtu_disc = MtuDiscoveryConfig::default();
        // 1350 + 48B RelayHeader = 1398 <= MAX_DATAGRAM_PAYLOAD (1400), safe across all P0..P5 tiers.
        mtu_disc.upper_bound(1350);

        let mut transport_cfg = TransportConfig::default();
        transport_cfg
            .congestion_controller_factory(Arc::new(BbrConfig::default()))
            .initial_mtu(SAFE_QUIC_MTU)
            .min_mtu(SAFE_QUIC_MTU)
            .mtu_discovery_config(Some(mtu_disc))
            .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
            .keep_alive_interval(Some(Duration::from_secs(5)))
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
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => {
                let _ = prober_shutdown.send(true);
                self.path_manager.unregister_session(session_id);
                return Err(err.into());
            }
            Err(_) => {
                let _ = prober_shutdown.send(true);
                self.path_manager.unregister_session(session_id);
                anyhow::bail!("QUIC handshake timed out");
            }
        };

        Ok(P2pSession {
            session_id,
            peer_id,
            connection,
            path_manager: Arc::clone(&self.path_manager),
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
    path_manager: Arc<PathManager>,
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
        self.connection.close(0u32.into(), b"session closed");
        self.path_manager.unregister_session(self.session_id);
    }
}

impl Drop for P2pSession {
    fn drop(&mut self) {
        let _ = self.prober_shutdown.send(true);
        self.path_manager.unregister_session(self.session_id);
    }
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

async fn gather_all_candidates(cfg: &NodeConfig, mux: &MuxSocket) -> Vec<Candidate> {
    let mut cands = Vec::new();
    if cfg.gather_system_interfaces {
        cands.extend(gather_local_candidates(
            Some(mux.v4_local_addr().port()),
            mux.v6_local_addr().map(|a| a.port()),
        ));
    }
    cands.extend(cfg.extra_candidates.iter().cloned());

    // Probe IPv4 and IPv6 public reflexive addresses in parallel!
    let v4_fut = async {
        if let Some(probe_v4) = cfg.probe_v4_addr {
            mux.probe_public_address(probe_v4, Duration::from_millis(800))
                .await
                .ok()
        } else {
            None
        }
    };
    let v6_fut = async {
        if let Some(probe_v6) = cfg.probe_v6_addr {
            mux.probe_public_address(probe_v6, Duration::from_millis(800))
                .await
                .ok()
        } else {
            None
        }
    };
    let (obs_v4, obs_v6) = tokio::join!(v4_fut, v6_fut);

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
    cands
}
