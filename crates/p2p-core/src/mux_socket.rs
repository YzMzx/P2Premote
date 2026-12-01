use crate::path_manager::{PathManager, PathRoute};
use crate::transport::UdpTransport;
use p2p_proto::crypto::{CertFingerprint, SessionId};
use p2p_proto::demux::{classify_packet, DemuxKind};
use p2p_proto::priority::PathPriority;
use p2p_proto::probe::AddressProbePacket;
use p2p_proto::punch::{PathControlKind, PathControlPacket};
use p2p_proto::relay::{
    decode_udp_relay_packet, encode_udp_relay_packet, read_tcp_relay_frame, write_tcp_relay_frame,
    RelayHeader, RelayKind, RelayRole,
};
use p2p_proto::tls::{build_tls13_client_config, PinnedServerCertVerifier};
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rustls::pki_types::ServerName;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use tracing::{debug, trace, warn};

struct InboundQuicQueue {
    packets: VecDeque<(SocketAddr, Vec<u8>)>,
    waker: Option<Waker>,
}

/// Single-socket UDP multiplexer + TCP/TLS relay bridge implementing `quinn::AsyncUdpSocket`.
///
/// All custom packets (0x10..=0x1F) are handled internally; QUIC packets (>= 0x40) are
/// transparently routed to/from `quinn` over the highest-priority healthy path (P0..P5).
pub struct MuxSocket {
    v4_local: SocketAddr,
    v6_local: Option<SocketAddr>,
    virtual_local: SocketAddr,
    v4_transport: Arc<dyn UdpTransport>,
    v6_transport: Option<Arc<dyn UdpTransport>>,
    v4_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    v6_tx: Option<mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    inbound_quic: Mutex<InboundQuicQueue>,
    pending_probes: Mutex<HashMap<u64, oneshot::Sender<SocketAddr>>>,
    path_manager: Arc<PathManager>,
    shutdown_tx: watch::Sender<bool>,
}

impl fmt::Debug for MuxSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxSocket")
            .field("v4_local", &self.v4_local)
            .field("v6_local", &self.v6_local)
            .field("virtual_local", &self.virtual_local)
            .finish()
    }
}

impl MuxSocket {
    pub fn new(
        v4: Arc<dyn UdpTransport>,
        v6: Option<Arc<dyn UdpTransport>>,
        path_manager: Arc<PathManager>,
    ) -> io::Result<Arc<Self>> {
        let v4_local = v4.local_addr()?;
        let v6_local = match &v6 {
            Some(sock) => Some(sock.local_addr()?),
            None => None,
        };
        let virtual_local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 9999);

        let (v4_tx, mut v4_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(2048);
        let (v6_tx, v6_rx_opt) = if v6.is_some() {
            let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mux = Arc::new(Self {
            v4_local,
            v6_local,
            virtual_local,
            v4_transport: Arc::clone(&v4),
            v6_transport: v6.as_ref().map(Arc::clone),
            v4_tx,
            v6_tx,
            inbound_quic: Mutex::new(InboundQuicQueue {
                packets: VecDeque::with_capacity(512),
                waker: None,
            }),
            pending_probes: Mutex::new(HashMap::new()),
            path_manager,
            shutdown_tx,
        });

        // IPv4 send pump
        {
            let transport = Arc::clone(&v4);
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        item = v4_rx.recv() => {
                            let Some((dst, data)) = item else { break; };
                            let _ = transport.send_to(&data, dst).await;
                        }
                    }
                }
            });
        }

        // IPv4 recv pump
        {
            let transport = Arc::clone(&v4);
            let mux_ref = Arc::clone(&mux);
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        res = transport.recv_from(&mut buf) => {
                            let Ok((n, src)) = res else { continue; };
                            mux_ref.handle_udp_rx(&buf[..n], src);
                        }
                    }
                }
            });
        }

        // Optional IPv6 send & recv pumps
        if let (Some(v6_sock), Some(mut v6_rx)) = (v6, v6_rx_opt) {
            {
                let transport = Arc::clone(&v6_sock);
                let mut shut = shutdown_rx.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = shut.changed() => {
                                if *shut.borrow() { break; }
                            }
                            item = v6_rx.recv() => {
                                let Some((dst, data)) = item else { break; };
                                let _ = transport.send_to(&data, dst).await;
                            }
                        }
                    }
                });
            }
            {
                let transport = Arc::clone(&v6_sock);
                let mux_ref = Arc::clone(&mux);
                let mut shut = shutdown_rx;
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        tokio::select! {
                            _ = shut.changed() => {
                                if *shut.borrow() { break; }
                            }
                            res = transport.recv_from(&mut buf) => {
                                let Ok((n, src)) = res else { continue; };
                                mux_ref.handle_udp_rx(&buf[..n], src);
                            }
                        }
                    }
                });
            }
        }

        Ok(mux)
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn v4_local_addr(&self) -> SocketAddr {
        self.v4_local
    }

    pub fn v6_local_addr(&self) -> Option<SocketAddr> {
        self.v6_local
    }

    pub fn path_manager(&self) -> &Arc<PathManager> {
        &self.path_manager
    }

    /// Zero-allocation fast path: attempts synchronous non-blocking OS UDP send first,
    /// falling back to the async send pump on `WouldBlock` or simulated transports.
    pub fn send_udp_raw_slice(&self, dst: SocketAddr, data: &[u8]) -> bool {
        match dst {
            SocketAddr::V4(_) => {
                if let Some(res) = self.v4_transport.try_send_to(data, dst) {
                    match res {
                        Ok(_) => return true,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => return false,
                    }
                }
                self.v4_tx.try_send((dst, data.to_vec())).is_ok()
            }
            SocketAddr::V6(_) => {
                if let Some(ref t) = self.v6_transport {
                    if let Some(res) = t.try_send_to(data, dst) {
                        match res {
                            Ok(_) => return true,
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => return false,
                        }
                    }
                }
                match &self.v6_tx {
                    Some(tx) => tx.try_send((dst, data.to_vec())).is_ok(),
                    None => false,
                }
            }
        }
    }

    /// Sends a raw UDP datagram over the IPv4 or IPv6 socket matching `dst`'s address family.
    pub fn send_udp_raw(&self, dst: SocketAddr, data: Vec<u8>) -> bool {
        match dst {
            SocketAddr::V4(_) => {
                if let Some(res) = self.v4_transport.try_send_to(&data, dst) {
                    match res {
                        Ok(_) => return true,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => return false,
                    }
                }
                self.v4_tx.try_send((dst, data)).is_ok()
            }
            SocketAddr::V6(_) => {
                if let Some(ref t) = self.v6_transport {
                    if let Some(res) = t.try_send_to(&data, dst) {
                        match res {
                            Ok(_) => return true,
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => return false,
                        }
                    }
                }
                match &self.v6_tx {
                    Some(tx) => tx.try_send((dst, data)).is_ok(),
                    None => false,
                }
            }
        }
    }

    /// Sends a payload encapsulated in a self-developed UDP Relay packet (P4).
    pub fn send_udp_relay(&self, relay_addr: SocketAddr, hdr: &RelayHeader, payload: &[u8]) -> bool {
        match encode_udp_relay_packet(hdr, payload) {
            Ok(encoded) => self.send_udp_raw(relay_addr, encoded),
            Err(err) => {
                warn!(%err, "failed to encode UDP relay packet");
                false
            }
        }
    }

    /// Probes our public reflexive IP:port via the server's UDP address-probe endpoint.
    pub async fn probe_public_address(
        &self,
        probe_server: SocketAddr,
        timeout: Duration,
    ) -> anyhow::Result<SocketAddr> {
        let tx_id: u64 = rand::random();
        let (tx, rx) = oneshot::channel();
        self.pending_probes.lock().insert(tx_id, tx);

        let req = AddressProbePacket::Request { tx_id }.encode();
        // Send up to 3 quick retries inside the timeout window in case of initial UDP loss.
        let mut rx = rx;
        let deadline = tokio::time::Instant::now() + timeout;
        for attempt in 0..3 {
            if !self.send_udp_raw(probe_server, req.clone()) {
                self.pending_probes.lock().remove(&tx_id);
                anyhow::bail!("no UDP transport available for address family of {probe_server}");
            }
            let wait = Duration::from_millis(250 * (attempt + 1));
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(wait.min(remaining), &mut rx).await {
                Ok(Ok(observed)) => return Ok(observed),
                Ok(Err(_)) => break,
                Err(_) => continue,
            }
        }
        self.pending_probes.lock().remove(&tx_id);
        anyhow::bail!("address probe to {probe_server} timed out")
    }

    /// Spawns a P5 TCP/TLS Relay tunnel for `session_id`.
    pub fn spawn_tcp_relay_tunnel(
        self: &Arc<Self>,
        session_id: SessionId,
        relay_tcp_addr: SocketAddr,
        relay_tls_cert_fp: Option<CertFingerprint>,
        role: RelayRole,
        auth_tag: [u8; 16],
        expires_unix_sec: u64,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mux = Arc::clone(self);
        tokio::spawn(async move {
            let verifier = match relay_tls_cert_fp {
                Some(fp) => PinnedServerCertVerifier::pinned(fp),
                None => PinnedServerCertVerifier::allow_any_self_signed(),
            };
            let tls_cfg = build_tls13_client_config(
                verifier,
                None,
                vec![b"p2premote-ctrl/1".to_vec()],
            )
            .expect("TLS 1.3 client config");
            let connector = TlsConnector::from(Arc::new(tls_cfg));

            let stream = match tokio::time::timeout(
                Duration::from_secs(5),
                TcpStream::connect(relay_tcp_addr),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    debug!(?session_id, %relay_tcp_addr, %err, "TCP/TLS relay connect failed");
                    return;
                }
                Err(_) => {
                    debug!(?session_id, %relay_tcp_addr, "TCP/TLS relay connect timed out");
                    return;
                }
            };
            let _ = stream.set_nodelay(true);

            let server_name = ServerName::try_from("p2p-server").unwrap();
            let tls_stream = match connector.connect(server_name, stream).await {
                Ok(s) => s,
                Err(err) => {
                    debug!(?session_id, %err, "TCP/TLS relay handshake failed");
                    return;
                }
            };

            let (mut reader, mut writer) = tokio::io::split(tls_stream);

            // Bind session on TCP/TLS relay
            let bind_hdr = RelayHeader {
                kind: RelayKind::Bind,
                flags: 0,
                session_id,
                role,
                auth_tag,
                expires_unix_sec,
            };
            if write_tcp_relay_frame(&mut writer, &bind_hdr.encode())
                .await
                .is_err()
            {
                return;
            }

            let ack_frame = match tokio::time::timeout(
                Duration::from_secs(5),
                read_tcp_relay_frame(&mut reader),
            )
            .await
            {
                Ok(Ok(f)) => f,
                _ => return,
            };
            match RelayHeader::decode(&ack_frame) {
                Ok(ack) if ack.kind == RelayKind::BindAck && ack.session_id == session_id => {}
                _ => return,
            }

            debug!(?session_id, %relay_tcp_addr, "P5 TCP/TLS relay tunnel bound");
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
            mux.path_manager.attach_tcp_relay(session_id, out_tx);

            let writer_task = tokio::spawn(async move {
                while let Some(frame) = out_rx.recv().await {
                    if write_tcp_relay_frame(&mut writer, &frame).await.is_err() {
                        break;
                    }
                }
            });

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                    }
                    res = read_tcp_relay_frame(&mut reader) => {
                        let Ok(frame) = res else { break; };
                        mux.handle_relayed_payload(session_id, PathRoute::TcpTlsRelay, &frame);
                    }
                }
            }

            writer_task.abort();
            mux.path_manager.detach_tcp_relay(session_id);
        });
    }

    fn handle_udp_rx(&self, data: &[u8], src: SocketAddr) {
        match classify_packet(data) {
            DemuxKind::AddressProbe => {
                if let Ok(AddressProbePacket::Response { tx_id, observed }) =
                    AddressProbePacket::decode(data)
                {
                    if let Some(waiter) = self.pending_probes.lock().remove(&tx_id) {
                        let _ = waiter.send(observed);
                    }
                }
            }
            DemuxKind::PathControl => {
                let Ok(sid) = PathControlPacket::peek_session_id(data) else {
                    return;
                };
                let Some(key) = self.path_manager.session_key(sid) else {
                    return;
                };
                let Ok(pkt) = PathControlPacket::decode_and_verify(data, &key) else {
                    trace!(?sid, %src, "dropped unauthenticated path control packet");
                    return;
                };
                let route = PathRoute::DirectUdp { remote: src };
                self.dispatch_path_control(sid, route, pkt);
            }
            DemuxKind::UdpRelay => {
                let Ok((hdr, payload)) = decode_udp_relay_packet(data) else {
                    return;
                };
                match hdr.kind {
                    RelayKind::BindAck => {
                        self.path_manager.mark_udp_relay_bound(hdr.session_id);
                        trace!(session = ?hdr.session_id, %src, "P4 UDP relay bound");
                    }
                    RelayKind::Data => {
                        let route = PathRoute::UdpRelay { relay_addr: src };
                        self.handle_relayed_payload(hdr.session_id, route, payload);
                    }
                    RelayKind::Bind => {}
                }
            }
            DemuxKind::Quic => {
                if let Some((sid, virtual_addr)) =
                    self.path_manager.lookup_session_by_remote_udp(src)
                {
                    self.path_manager
                        .on_quic_rx(sid, PathRoute::DirectUdp { remote: src });
                    self.deliver_quic_packet(virtual_addr, data.to_vec());
                } else {
                    trace!(%src, len = data.len(), "dropped QUIC packet from unknown direct peer");
                }
            }
            DemuxKind::Unknown(_) => {}
        }
    }

    fn handle_relayed_payload(&self, session_id: SessionId, route: PathRoute, payload: &[u8]) {
        match classify_packet(payload) {
            DemuxKind::PathControl => {
                let Some(key) = self.path_manager.session_key(session_id) else {
                    return;
                };
                if let Ok(pkt) = PathControlPacket::decode_and_verify(payload, &key) {
                    if pkt.session_id == session_id {
                        self.dispatch_path_control(session_id, route, pkt);
                    }
                }
            }
            DemuxKind::Quic => {
                if let Some(virtual_addr) = self.path_manager.virtual_addr_for_session(session_id) {
                    self.path_manager.on_quic_rx(session_id, route);
                    self.deliver_quic_packet(virtual_addr, payload.to_vec());
                }
            }
            _ => {}
        }
    }

    fn dispatch_path_control(
        &self,
        session_id: SessionId,
        route: PathRoute,
        pkt: PathControlPacket,
    ) {
        match pkt.kind {
            PathControlKind::PunchPing => {
                self.path_manager
                    .on_punch_ping(session_id, route, pkt.priority);
                // Immediately echo PunchPong back over the exact same route.
                if let Some((key, relay, _)) = self.path_manager.paths_for_probe(session_id) {
                    let pong = PathControlPacket {
                        kind: PathControlKind::PunchPong,
                        priority: match route {
                            PathRoute::DirectUdp { .. } => pkt.priority,
                            PathRoute::UdpRelay { .. } => PathPriority::UdpRelay,
                            PathRoute::TcpTlsRelay => PathPriority::TcpTlsRelay,
                        },
                        session_id,
                        path_id: pkt.path_id,
                        nonce: pkt.nonce,
                        timestamp_ms: pkt.timestamp_ms,
                    };
                    let bytes = pong.encode_signed(&key).to_vec();
                    self.send_via_route(session_id, route, &relay, bytes);
                }
            }
            PathControlKind::PunchPong => {
                self.path_manager
                    .on_punch_pong(session_id, route, pkt.nonce);
            }
            PathControlKind::PathClose => {}
        }
    }

    pub fn send_via_route(
        &self,
        session_id: SessionId,
        route: PathRoute,
        relay: &crate::path_manager::RelayRuntime,
        payload: Vec<u8>,
    ) -> bool {
        match route {
            PathRoute::DirectUdp { remote } => self.send_udp_raw(remote, payload),
            PathRoute::UdpRelay { relay_addr } => {
                let hdr = RelayHeader {
                    kind: RelayKind::Data,
                    flags: 0,
                    session_id,
                    role: relay.role,
                    auth_tag: relay.auth_tag,
                    expires_unix_sec: relay.expires_unix_sec,
                };
                self.send_udp_relay(relay_addr, &hdr, &payload)
            }
            PathRoute::TcpTlsRelay => match &relay.tcp_tx {
                Some(tx) => tx.try_send(payload).is_ok(),
                None => false,
            },
        }
    }

    fn deliver_quic_packet(&self, virtual_peer: SocketAddr, packet: Vec<u8>) {
        let mut q = self.inbound_quic.lock();
        if q.packets.len() < 4096 {
            q.packets.push_back((virtual_peer, packet));
        }
        if let Some(waker) = q.waker.take() {
            waker.wake();
        }
    }
}

#[derive(Debug)]
struct MuxPoller;

impl UdpPoller for MuxPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for MuxSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MuxPoller)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let Some((sid, route, relay)) = self.path_manager.resolve_outbound(transmit.destination)
        else {
            // No route ready yet — QUIC will naturally retransmit after pacing/PTO.
            return Ok(());
        };
        match route {
            PathRoute::DirectUdp { remote } => {
                let _ = self.send_udp_raw_slice(remote, transmit.contents);
            }
            PathRoute::UdpRelay { relay_addr } => {
                if let Some(relay) = relay {
                    let hdr = RelayHeader {
                        kind: RelayKind::Data,
                        flags: 0,
                        session_id: sid,
                        role: relay.role,
                        auth_tag: relay.auth_tag,
                        expires_unix_sec: relay.expires_unix_sec,
                    };
                    let _ = self.send_udp_relay(relay_addr, &hdr, transmit.contents);
                }
            }
            PathRoute::TcpTlsRelay => {
                if let Some(relay) = relay {
                    if let Some(ref tx) = relay.tcp_tx {
                        let _ = tx.try_send(transmit.contents.to_vec());
                    }
                }
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut q = self.inbound_quic.lock();
        if q.packets.is_empty() {
            q.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mut count = 0;
        let max = bufs.len().min(meta.len());
        while count < max {
            let Some((peer_addr, pkt)) = q.packets.pop_front() else {
                break;
            };
            let n = pkt.len().min(bufs[count].len());
            bufs[count][..n].copy_from_slice(&pkt[..n]);
            meta[count] = RecvMeta {
                addr: peer_addr,
                len: n,
                stride: n,
                ecn: None,
                dst_ip: Some(self.virtual_local.ip()),
            };
            count += 1;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.virtual_local)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}
