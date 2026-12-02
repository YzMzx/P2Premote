use crate::path_manager::{PathManager, PathRoute};
use crate::transport::UdpTransport;
use arc_swap::ArcSwap;
use p2p_proto::crypto::{CertFingerprint, SessionId};
use p2p_proto::demux::{classify_packet, DemuxKind};
use p2p_proto::priority::{NatMappingKind, PathPriority};
use p2p_proto::probe::AddressProbePacket;
use p2p_proto::punch::{PathControlKind, PathControlPacket};
use p2p_proto::relay::{
    append_tcp_relay_frame, decode_observed_addr, decode_udp_relay_packet, encode_udp_relay_into,
    read_tcp_relay_frame, write_tcp_relay_frame, RelayHeader, RelayKind, RelayRole,
    RELAY_HEADER_LEN,
};
use p2p_proto::tls::{build_tls13_client_config, PinnedServerCertVerifier};
use p2p_proto::MAX_DATAGRAM_PAYLOAD;
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use tracing::{debug, trace, warn};

const RING_SLOTS: usize = 512;
const RING_SLOT_INIT_CAP: usize = 1600;
const P5_CHANNEL_CAPACITY: usize = 512;
/// Coalesce up to 32 KiB (~24+ full QUIC frames >> MAX_GSO_BURST_SEGMENTS) per P5 TLS write batch
/// so a single writer drain always frees enough channel capacity for the next atomic GSO Transmit.
const MAX_TLS_BATCH_BYTES: usize = 32 * 1024;

const BP_V4: u8 = 1 << 0;
const BP_V6: u8 = 1 << 1;
const BP_PROMOTED: u8 = 1 << 2;
const BP_TCP: u8 = 1 << 3;
const BP_SIM: u8 = 1 << 4;

struct RingSlot {
    peer: SocketAddr,
    data: Vec<u8>,
}

/// Pre-allocated fixed-slot ring buffer used ONLY for P5 TCP/TLS relay RX and non-direct-poll
/// test simulators (eliminates per-packet `Vec` heap allocation in steady state).
struct FixedQuicRing {
    slots: Vec<RingSlot>,
    head: usize,
    tail: usize,
    len: usize,
    waker: Option<Waker>,
}

impl FixedQuicRing {
    fn new(capacity: usize) -> Self {
        let dummy = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(RingSlot {
                peer: dummy,
                data: Vec::with_capacity(RING_SLOT_INIT_CAP),
            });
        }
        Self {
            slots,
            head: 0,
            tail: 0,
            len: 0,
            waker: None,
        }
    }

    fn push_slice(&mut self, peer: SocketAddr, payload: &[u8]) -> Option<Waker> {
        if self.len == self.slots.len() {
            return None;
        }
        let slot = &mut self.slots[self.tail];
        slot.peer = peer;
        slot.data.clear();
        slot.data.extend_from_slice(payload);
        self.tail = (self.tail + 1) % self.slots.len();
        self.len += 1;
        self.waker.take()
    }

    fn pop_into(&mut self, dst: &mut [u8]) -> Option<(SocketAddr, usize)> {
        if self.len == 0 {
            return None;
        }
        let slot = &self.slots[self.head];
        let n = slot.data.len().min(dst.len());
        dst[..n].copy_from_slice(&slot.data[..n]);
        let peer = slot.peer;
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        Some((peer, n))
    }
}

#[derive(Clone)]
struct SessionDirectEntry {
    session_id: SessionId,
    transport: Arc<dyn UdpTransport>,
    fallback_tx: Option<mpsc::Sender<(SocketAddr, Vec<u8>)>>,
}

#[inline]
fn is_retryable_udp_send_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

#[inline]
fn copy_between_io_slices(
    bufs: &mut [IoSliceMut<'_>],
    src_idx: usize,
    src_range: Range<usize>,
    dst_idx: usize,
) {
    debug_assert!(dst_idx < src_idx);
    let (left, right) = bufs.split_at_mut(src_idx);
    let src = &right[0][src_range];
    let dst = &mut left[dst_idx][..src.len()];
    dst.copy_from_slice(src);
}

/// Single-socket UDP multiplexer + TCP/TLS relay bridge implementing `quinn::AsyncUdpSocket`.
///
/// Production hot-path design:
/// - **Zero-copy batched RX**: `poll_recv` polls OS UDP sockets directly via `quinn::udp::UdpSocketState`
///   (GRO/recvmmsg/WSARecvMsg) into Quinn's `bufs[..]`. Direct QUIC datagrams (including GRO super-buffers)
///   are delivered in-place with zero copies; P4 UDP relay QUIC payloads are memmoved in-place; control
///   packets (`0x10..=0x1F`) are handled inline. No recv pump tasks, no `BoxFuture`, no `to_vec()`.
/// - **Zero-alloc TX + UDP GSO + real backpressure**: `try_send` reads the lock-free `HotRouteTable`,
///   sends Direct UDP via `UdpSocketState::send` (GSO `UDP_SEND_MSG_SIZE` / `UDP_SEGMENT`), encodes
///   P4 UDP relay packets in a stack buffer, and propagates genuine `WouldBlock` paired with a real
///   `MuxPoller` waiting on OS socket writability / P5 channel capacity.
/// - **Pre-allocated fixed-slot ring buffer**: only used for P5 TCP/TLS relay RX and non-direct-poll
///   simulated test transports.
pub struct MuxSocket {
    v4_local: SocketAddr,
    v6_local: Option<SocketAddr>,
    virtual_local: SocketAddr,
    v4_transport: Arc<dyn UdpTransport>,
    v6_transport: Option<Arc<dyn UdpTransport>>,
    /// Fallback async send pump channels (only populated for non-direct-poll simulated transports).
    v4_tx: Option<mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    v6_tx: Option<mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    has_session_direct: AtomicBool,
    /// Monotonic generation bumped whenever a Birthday ephemeral socket is promoted to prevent
    /// lost-wakeup races between `attach_session_direct_transport` and `poll_recv`.
    promoted_gen: AtomicU64,
    session_direct_transports: ArcSwap<Vec<SessionDirectEntry>>,
    /// Fast atomic count of queued packets in `inbound_ring` so direct-poll RX skips locking when 0.
    ring_len: AtomicUsize,
    inbound_ring: Mutex<FixedQuicRing>,
    /// Set true once Quinn's Endpoint owns `poll_recv` so standalone probe loops never race its waker.
    endpoint_polling: AtomicBool,
    /// Bitmask of transports that most recently returned `WouldBlock` in `try_send`.
    backpressure_mask: AtomicU8,
    /// Wakers registered by one or more `MuxPoller` instances waiting on `BP_TCP` or `BP_SIM`.
    tx_backpressure_wakers: Mutex<Vec<Waker>>,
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
            .field("v4_direct_poll", &self.v4_transport.supports_direct_poll())
            .field("max_gso", &self.v4_transport.max_transmit_segments())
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

        let v4_direct = v4.supports_direct_poll();
        let (v4_tx, v4_rx_opt) = if !v4_direct {
            let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(2048);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let v6_direct = v6.as_ref().is_some_and(|s| s.supports_direct_poll());
        let (v6_tx, v6_rx_opt) = if v6.is_some() && !v6_direct {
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
            has_session_direct: AtomicBool::new(false),
            promoted_gen: AtomicU64::new(0),
            session_direct_transports: ArcSwap::from_pointee(Vec::new()),
            ring_len: AtomicUsize::new(0),
            inbound_ring: Mutex::new(FixedQuicRing::new(RING_SLOTS)),
            endpoint_polling: AtomicBool::new(false),
            backpressure_mask: AtomicU8::new(0),
            tx_backpressure_wakers: Mutex::new(Vec::new()),
            pending_probes: Mutex::new(HashMap::new()),
            path_manager,
            shutdown_tx,
        });

        // Only spawn IPv4 background send/recv pumps for non-direct-poll transports (simulators).
        // Production RealUdpTransport sockets are polled directly inside AsyncUdpSocket::poll_recv
        // and sent synchronously via try_send_transmit!
        if let Some(mut v4_rx) = v4_rx_opt {
            {
                let transport = Arc::clone(&v4);
                let mux_ref = Arc::clone(&mux);
                let mut shut = shutdown_rx.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = shut.changed() => {
                                if *shut.borrow() { break; }
                            }
                            item = v4_rx.recv() => {
                                let Some((dst, data)) = item else { break; };
                                mux_ref.clear_backpressure(BP_SIM);
                                let _ = transport.send_to(&data, dst).await;
                            }
                        }
                    }
                    mux_ref.clear_backpressure(BP_SIM);
                });
            }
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
        }

        // Optional IPv6 background pumps (only for non-direct-poll transports)
        if let (Some(v6_sock), Some(mut v6_rx)) = (v6, v6_rx_opt) {
            {
                let transport = Arc::clone(&v6_sock);
                let mux_ref = Arc::clone(&mux);
                let mut shut = shutdown_rx.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = shut.changed() => {
                                if *shut.borrow() { break; }
                            }
                            item = v6_rx.recv() => {
                                let Some((dst, data)) = item else { break; };
                                mux_ref.clear_backpressure(BP_SIM);
                                let _ = transport.send_to(&data, dst).await;
                            }
                        }
                    }
                    mux_ref.clear_backpressure(BP_SIM);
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
        self.session_direct_transports.store(Arc::new(Vec::new()));
        self.has_session_direct.store(false, Ordering::Release);
        self.clear_backpressure(BP_TCP | BP_SIM);
        self.wake_poll_recv();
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

    /// Marks this `MuxSocket` as attached to a live Quinn `Endpoint`, preventing
    /// `probe_public_address` from concurrently calling `recv_from` on the same OS socket
    /// (which would clobber Tokio's single reader waker slot owned by `EndpointDriver`).
    pub fn mark_endpoint_attached(&self) {
        self.endpoint_polling.store(true, Ordering::Release);
    }

    /// Spawns a fresh ephemeral IPv4 UDP socket behind the same OS/simulated NAT box
    /// (used by Birthday Paradox multi-socket NAT hole punching).
    pub async fn spawn_ephemeral_v4(&self) -> io::Result<Option<Arc<dyn UdpTransport>>> {
        self.v4_transport.spawn_ephemeral().await
    }

    /// Promotes a winning Birthday Paradox ephemeral UDP socket to handle direct UDP I/O
    /// for `session_id` without interrupting P4/P5 relays or the live QUIC connection.
    pub fn attach_session_direct_transport(
        self: &Arc<Self>,
        session_id: SessionId,
        transport: Arc<dyn UdpTransport>,
        session_shutdown: watch::Receiver<bool>,
    ) {
        transport.promote_buffers();
        let is_direct = transport.supports_direct_poll();
        let (fallback_tx, fallback_rx) = if !is_direct {
            let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(2048);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        // Atomically insert/replace entry in lock-free ArcSwap list
        self.session_direct_transports.rcu(|cur| {
            let mut next = Vec::with_capacity(cur.len() + 1);
            for item in cur.iter() {
                if item.session_id != session_id {
                    next.push(item.clone());
                }
            }
            next.push(SessionDirectEntry {
                session_id,
                transport: Arc::clone(&transport),
                fallback_tx: fallback_tx.clone(),
            });
            next
        });
        self.has_session_direct.store(true, Ordering::Release);
        self.promoted_gen.fetch_add(1, Ordering::AcqRel);

        if is_direct {
            // Wake Quinn's poll_recv so it registers readiness on the newly promoted OS socket!
            self.wake_poll_recv();
            // Detach cleanly when session or mux shuts down.
            let mux_ref = Arc::clone(self);
            let mut sess_shut = session_shutdown;
            let mut mux_shut = self.shutdown_tx.subscribe();
            tokio::spawn(async move {
                tokio::select! {
                    _ = sess_shut.wait_for(|v| *v) => {}
                    _ = mux_shut.wait_for(|v| *v) => {}
                }
                mux_ref.detach_session_direct_transport(session_id);
            });
        } else if let Some(mut rx) = fallback_rx {
            // Send pump for simulated promoted session socket
            {
                let t = Arc::clone(&transport);
                let mux_ref = Arc::clone(self);
                let mut sess_shut = session_shutdown.clone();
                let mut mux_shut = self.shutdown_tx.subscribe();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = sess_shut.changed() => {
                                if *sess_shut.borrow() { break; }
                            }
                            _ = mux_shut.changed() => {
                                if *mux_shut.borrow() { break; }
                            }
                            item = rx.recv() => {
                                let Some((dst, data)) = item else { break; };
                                mux_ref.clear_backpressure(BP_SIM);
                                let _ = t.send_to(&data, dst).await;
                            }
                        }
                    }
                    mux_ref.clear_backpressure(BP_SIM);
                });
            }

            // Recv pump for simulated promoted session socket
            {
                let t = Arc::clone(&transport);
                let mux_ref = Arc::clone(self);
                let mut sess_shut = session_shutdown;
                let mut mux_shut = self.shutdown_tx.subscribe();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        tokio::select! {
                            _ = sess_shut.changed() => {
                                if *sess_shut.borrow() { break; }
                            }
                            _ = mux_shut.changed() => {
                                if *mux_shut.borrow() { break; }
                            }
                            res = t.recv_from(&mut buf) => {
                                let Ok((n, src)) = res else { continue; };
                                mux_ref.handle_udp_rx(&buf[..n], src);
                            }
                        }
                    }
                    mux_ref.detach_session_direct_transport(session_id);
                });
            }
        }
    }

    pub fn detach_session_direct_transport(&self, session_id: SessionId) {
        let mut now_empty = false;
        self.session_direct_transports.rcu(|cur| {
            let next: Vec<SessionDirectEntry> = cur
                .iter()
                .filter(|e| e.session_id != session_id)
                .cloned()
                .collect();
            now_empty = next.is_empty();
            next
        });
        if now_empty {
            self.has_session_direct.store(false, Ordering::Release);
        }
    }

    /// Injects an inbound UDP datagram received on an ephemeral Birthday socket into demux.
    pub fn inject_inbound_udp(&self, data: &[u8], src: SocketAddr) {
        self.handle_udp_rx(data, src);
    }

    #[inline]
    fn mark_backpressure(&self, bit: u8) {
        self.backpressure_mask.fetch_or(bit, Ordering::Release);
    }

    #[inline]
    fn clear_backpressure(&self, bits: u8) {
        let prev = self.backpressure_mask.fetch_and(!bits, Ordering::AcqRel);
        if (prev & bits) != 0 {
            let wakers: Vec<Waker> = std::mem::take(&mut *self.tx_backpressure_wakers.lock());
            for w in wakers {
                w.wake();
            }
        }
    }

    #[inline]
    fn wake_poll_recv(&self) {
        if let Some(w) = self.inbound_ring.lock().waker.take() {
            w.wake();
        }
    }

    fn send_control_via_transport(
        transport: &dyn UdpTransport,
        fallback_tx: Option<&mpsc::Sender<(SocketAddr, Vec<u8>)>>,
        dst: SocketAddr,
        data: &[u8],
    ) -> bool {
        if let Some(res) = transport.try_send_to(data, dst) {
            match res {
                Ok(_) => return true,
                Err(err) if is_retryable_udp_send_err(&err) => {
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                    ) {
                        if let Some(Ok(_)) = transport.try_send_to(data, dst) {
                            return true;
                        }
                    }
                    // For control probes on direct OS socket, WouldBlock drops once and retries next tick.
                    if fallback_tx.is_none() {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
        match fallback_tx {
            Some(tx) => tx.try_send((dst, data.to_vec())).is_ok(),
            None => false,
        }
    }

    /// Zero-allocation fast path for control/raw UDP datagrams.
    pub fn send_udp_raw_slice(&self, dst: SocketAddr, data: &[u8]) -> bool {
        match dst {
            SocketAddr::V4(_) => Self::send_control_via_transport(
                self.v4_transport.as_ref(),
                self.v4_tx.as_ref(),
                dst,
                data,
            ),
            SocketAddr::V6(_) => match &self.v6_transport {
                Some(t) => Self::send_control_via_transport(
                    t.as_ref(),
                    self.v6_tx.as_ref(),
                    dst,
                    data,
                ),
                None => false,
            },
        }
    }

    /// Sends a raw UDP datagram over the IPv4 or IPv6 socket matching `dst`'s address family.
    pub fn send_udp_raw(&self, dst: SocketAddr, data: Vec<u8>) -> bool {
        self.send_udp_raw_slice(dst, &data)
    }

    /// Zero-allocation stack-buffer encoder + sender for self-developed UDP Relay packets (P4).
    pub fn send_udp_relay(&self, relay_addr: SocketAddr, hdr: &RelayHeader, payload: &[u8]) -> bool {
        let mut stack_buf = [0u8; RELAY_HEADER_LEN + MAX_DATAGRAM_PAYLOAD];
        match encode_udp_relay_into(hdr, payload, &mut stack_buf) {
            Ok(total) => self.send_udp_raw_slice(relay_addr, &stack_buf[..total]),
            Err(err) => {
                warn!(%err, "failed to encode UDP relay packet");
                false
            }
        }
    }

    /// Probes our public reflexive IP:port via a server UDP address-probe endpoint.
    /// Uses balanced retry slices across the timeout budget so high-RTT WAN links succeed reliably.
    pub async fn probe_public_address(
        &self,
        probe_server: SocketAddr,
        timeout: Duration,
    ) -> anyhow::Result<SocketAddr> {
        let tx_id: u64 = rand::random();
        let (tx, rx) = oneshot::channel();
        self.pending_probes.lock().insert(tx_id, tx);

        let req = AddressProbePacket::Request { tx_id }.encode();
        let mut rx = rx;
        // Fast exponential retry schedule so a single dropped probe on a 50ms WAN recovers
        // in ~200ms while still giving high-RTT (400ms+) links full budget on later slices.
        let attempt_slices = [
            Duration::from_millis(150),
            Duration::from_millis(250),
            Duration::from_millis(450),
            timeout,
        ];
        let deadline = tokio::time::Instant::now() + timeout;
        let transport_for_standalone = match probe_server {
            SocketAddr::V4(_) => Some(Arc::clone(&self.v4_transport)),
            SocketAddr::V6(_) => self.v6_transport.as_ref().map(Arc::clone),
        };

        for slice in attempt_slices {
            if !self.send_udp_raw_slice(probe_server, &req) {
                self.pending_probes.lock().remove(&tx_id);
                anyhow::bail!("no UDP transport available for address family of {probe_server}");
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let wait = slice.min(remaining);

            // In production, Quinn's Endpoint driver is already polling poll_recv continuously.
            // If probe_public_address is invoked standalone (before an Endpoint exists), also
            // drain the direct socket locally while awaiting the oneshot so standalone callers work.
            if !self.endpoint_polling.load(Ordering::Acquire) {
                if let Some(ref t) = transport_for_standalone {
                    if t.supports_direct_poll() {
                        let slice_deadline = tokio::time::Instant::now() + wait;
                        let mut tmp = [0u8; 2048];
                        loop {
                            let rem =
                                slice_deadline.saturating_duration_since(tokio::time::Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            tokio::select! {
                                res = &mut rx => {
                                    return match res {
                                        Ok(observed) => Ok(observed),
                                        Err(_) => anyhow::bail!("address probe waiter dropped"),
                                    };
                                }
                                r = t.recv_from(&mut tmp) => {
                                    if let Ok((n, src)) = r {
                                        self.handle_udp_rx(&tmp[..n], src);
                                    }
                                }
                                _ = tokio::time::sleep(rem) => break,
                            }
                        }
                        continue;
                    }
                }
            }

            match tokio::time::timeout(wait, &mut rx).await {
                Ok(Ok(observed)) => return Ok(observed),
                Ok(Err(_)) => break,
                Err(_) => continue,
            }
        }
        self.pending_probes.lock().remove(&tx_id);
        anyhow::bail!("address probe to {probe_server} timed out")
    }

    /// Sequential dual-port IPv4 NAT profiler: probes `primary`, then (if `primary` succeeds and
    /// `secondary` is distinct) probes `secondary` to classify Cone vs SymmetricSequential (with stride)
    /// vs SymmetricRandom (with ephemeral port range).
    pub async fn probe_dual_port_v4(
        &self,
        primary: SocketAddr,
        secondary: Option<SocketAddr>,
        timeout: Duration,
    ) -> (Option<SocketAddr>, NatMappingKind) {
        let sec = secondary.filter(|s| *s != primary && s.is_ipv4());
        let Some(sec_addr) = sec else {
            let first = self.probe_public_address(primary, timeout).await.ok();
            return (first, NatMappingKind::Unknown);
        };

        // Run primary first (for clean sequential stride ordering). If primary hasn't answered
        // within half the budget (capped at 600ms), launch secondary in parallel for the remainder
        // so lossy single-port recovers fast and UDP-blocked links fail in 1x timeout instead of 2x!
        let deadline = tokio::time::Instant::now() + timeout;
        let phase1 = (timeout / 2).min(Duration::from_millis(600));
        let mut p1 = Box::pin(self.probe_public_address(primary, timeout));

        match tokio::time::timeout(phase1, &mut p1).await {
            Ok(Ok(first)) => {
                let sec_budget = deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .max(Duration::from_millis(600))
                    .min(Duration::from_millis(1200));
                match self.probe_public_address(sec_addr, sec_budget).await {
                    Ok(second) => {
                        let nat = NatMappingKind::infer_from_dual_probe(first, second);
                        let chosen = match nat {
                            NatMappingKind::SymmetricSequential { .. } => second,
                            _ => first,
                        };
                        (Some(chosen), nat)
                    }
                    Err(_) => (Some(first), NatMappingKind::Unknown),
                }
            }
            Ok(Err(_)) => {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return (None, NatMappingKind::Unknown);
                }
                let fb = self.probe_public_address(sec_addr, rem).await.ok();
                (fb, NatMappingKind::Unknown)
            }
            Err(_) => {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return (None, NatMappingKind::Unknown);
                }
                let mut p2 = Box::pin(self.probe_public_address(sec_addr, rem));
                tokio::select! {
                    r1 = &mut p1 => {
                        match r1 {
                            Ok(first) => {
                                // p2 is already in-flight (sent after p1); give it a brief window to complete dual-probe.
                                let extra = deadline
                                    .saturating_duration_since(tokio::time::Instant::now())
                                    .min(Duration::from_millis(500));
                                match tokio::time::timeout(extra, &mut p2).await {
                                    Ok(Ok(second)) => {
                                        let nat = NatMappingKind::infer_from_dual_probe(first, second);
                                        let chosen = match nat {
                                            NatMappingKind::SymmetricSequential { .. } => second,
                                            _ => first,
                                        };
                                        (Some(chosen), nat)
                                    }
                                    _ => (Some(first), NatMappingKind::Unknown),
                                }
                            }
                            Err(_) => {
                                let fb = p2.await.ok();
                                (fb, NatMappingKind::Unknown)
                            }
                        }
                    }
                    r2 = &mut p2 => {
                        match r2 {
                            Ok(second) => (Some(second), NatMappingKind::Unknown),
                            Err(_) => {
                                let fb = p1.await.ok();
                                (fb, NatMappingKind::Unknown)
                            }
                        }
                    }
                }
            }
        }
    }

    /// Spawns a P5 TCP/TLS Relay tunnel for `session_id` with batched TLS record writes
    /// and real channel backpressure notifications.
    #[allow(clippy::too_many_arguments)]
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

            let stream = tokio::select! {
                _ = shutdown_rx.wait_for(|v| *v) => return,
                res = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(relay_tcp_addr)) => {
                    match res {
                        Ok(Ok(s)) => s,
                        Ok(Err(err)) => {
                            debug!(?session_id, %relay_tcp_addr, %err, "TCP/TLS relay connect failed");
                            return;
                        }
                        Err(_) => {
                            debug!(?session_id, %relay_tcp_addr, "TCP/TLS relay connect timed out");
                            return;
                        }
                    }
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

            if *shutdown_rx.borrow() {
                return;
            }

            debug!(?session_id, %relay_tcp_addr, "P5 TCP/TLS relay tunnel bound");
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(P5_CHANNEL_CAPACITY);
            mux.path_manager.attach_tcp_relay(session_id, out_tx);

            let mux_w = Arc::clone(&mux);
            let writer_task = tokio::spawn(async move {
                let mut batch = Vec::with_capacity(MAX_TLS_BATCH_BYTES);
                while let Some(first) = out_rx.recv().await {
                    batch.clear();
                    if append_tcp_relay_frame(&mut batch, &first).is_err() {
                        continue;
                    }
                    // Coalesce all immediately queued frames up to ~16 KiB into a single TLS 1.3 record.
                    while batch.len() < MAX_TLS_BATCH_BYTES {
                        match out_rx.try_recv() {
                            Ok(next) => {
                                let _ = append_tcp_relay_frame(&mut batch, &next);
                            }
                            Err(_) => break,
                        }
                    }
                    // Channel now has space — wake Quinn if it was backpressured on P5!
                    mux_w.clear_backpressure(BP_TCP);
                    if writer.write_all(&batch).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
                mux_w.clear_backpressure(BP_TCP);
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
            mux.clear_backpressure(BP_TCP);
            debug!(?session_id, %relay_tcp_addr, "P5 TCP/TLS relay tunnel closed");
        });
    }

    /// Handles control-plane UDP packets (`AddressProbe`, `PathControl`) in-place.
    fn handle_control_udp_rx(&self, data: &[u8], src: SocketAddr) {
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
            _ => {}
        }
    }

    fn handle_relayed_control(&self, session_id: SessionId, route: PathRoute, payload: &[u8]) {
        let Some(key) = self.path_manager.session_key(session_id) else {
            return;
        };
        if let Ok(pkt) = PathControlPacket::decode_and_verify(payload, &key) {
            if pkt.session_id == session_id {
                self.dispatch_path_control(session_id, route, pkt);
            }
        }
    }

    /// Fallback UDP RX handler used by non-direct-poll simulators, Birthday socket injection,
    /// and rare mixed GRO buffers. Pushes QUIC packets into the pre-allocated `FixedQuicRing`.
    fn handle_udp_rx(&self, data: &[u8], src: SocketAddr) {
        match classify_packet(data) {
            DemuxKind::AddressProbe | DemuxKind::PathControl => {
                self.handle_control_udp_rx(data, src);
            }
            DemuxKind::UdpRelay => {
                let Ok((hdr, payload)) = decode_udp_relay_packet(data) else {
                    return;
                };
                match hdr.kind {
                    RelayKind::BindAck => {
                        self.path_manager.mark_udp_relay_bound(hdr.session_id);
                        if let Some(observed) = decode_observed_addr(payload) {
                            self.path_manager
                                .record_relay_observed_addr(hdr.session_id, observed);
                        }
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
                let hot = self.path_manager.load_hot_routes();
                if let Some(entry) = hot.lookup_direct_rx(src) {
                    let now_ms = self.path_manager.coarse_now_ms();
                    entry.stats.record_rx(now_ms);
                    let sid = entry.session_id;
                    let vaddr = entry.rx_virtual_addr;
                    let needs_fb = entry.needs_fallback_route;
                    drop(hot);
                    if needs_fb {
                        self.path_manager
                            .record_fallback_rx_route(sid, PathRoute::DirectUdp { remote: src });
                    }
                    self.deliver_quic_slice(vaddr, data);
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
                self.handle_relayed_control(session_id, route, payload);
            }
            DemuxKind::Quic => {
                let hot = self.path_manager.load_hot_routes();
                if let Some(entry) = hot.lookup_relay_rx(&session_id) {
                    let now_ms = self.path_manager.coarse_now_ms();
                    match route {
                        PathRoute::UdpRelay { .. } => {
                            if let Some(ref s) = entry.udp_relay_stats {
                                s.record_rx(now_ms);
                            }
                        }
                        PathRoute::TcpTlsRelay => {
                            if let Some(ref s) = entry.tcp_relay_stats {
                                s.record_rx(now_ms);
                            }
                        }
                        PathRoute::DirectUdp { .. } => {}
                    }
                    let vaddr = entry.rx_virtual_addr;
                    let needs_fb = entry.needs_fallback_route;
                    drop(hot);
                    if needs_fb {
                        self.path_manager.record_fallback_rx_route(session_id, route);
                    }
                    self.deliver_quic_slice(vaddr, payload);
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
                let triggered = self
                    .path_manager
                    .on_punch_ping(session_id, route, pkt.priority);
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
                    let bytes = pong.encode_signed(&key);
                    self.send_via_route_slice(session_id, route, &relay, &bytes);

                    if let Some((trig_path_id, trig_prio)) = triggered {
                        let rev_nonce: u64 = rand::random();
                        let rev_ping = PathControlPacket {
                            kind: PathControlKind::PunchPing,
                            priority: trig_prio,
                            session_id,
                            path_id: trig_path_id,
                            nonce: rev_nonce,
                            timestamp_ms: pkt.timestamp_ms,
                        };
                        let rev_bytes = rev_ping.encode_signed(&key);
                        if self.send_via_route_slice(session_id, route, &relay, &rev_bytes) {
                            self.path_manager
                                .record_ping_sent(session_id, trig_path_id, rev_nonce);
                            trace!(?session_id, trig_path_id, ?route, "sent ICE triggered PunchPing");
                        }
                    }
                }
            }
            PathControlKind::PunchPong => {
                self.path_manager.on_punch_pong_with_ts(
                    session_id,
                    route,
                    pkt.nonce,
                    Some(pkt.timestamp_ms),
                );
            }
            PathControlKind::PathClose => {
                self.path_manager.on_path_close(session_id, route);
            }
        }
    }

    /// Best-effort sends an authenticated `PathClose` notification over the active path on session close.
    pub fn send_path_close(&self, session_id: SessionId) {
        if let Some((key, relay, paths)) = self.path_manager.paths_for_probe(session_id) {
            for (path_id, priority, route, state) in paths {
                if state == crate::path_manager::PathState::Active {
                    let pkt = PathControlPacket {
                        kind: PathControlKind::PathClose,
                        priority,
                        session_id,
                        path_id,
                        nonce: rand::random(),
                        timestamp_ms: 0,
                    };
                    let bytes = pkt.encode_signed(&key);
                    self.send_via_route_slice(session_id, route, &relay, &bytes);
                    break;
                }
            }
        }
    }

    pub fn send_via_route_slice(
        &self,
        session_id: SessionId,
        route: PathRoute,
        relay: &crate::path_manager::RelayRuntime,
        payload: &[u8],
    ) -> bool {
        match route {
            PathRoute::DirectUdp { remote } => {
                if remote.is_ipv4() && self.has_session_direct.load(Ordering::Relaxed) {
                    let list = self.session_direct_transports.load();
                    if let Some(ov) = list.iter().find(|e| e.session_id == session_id) {
                        return Self::send_control_via_transport(
                            ov.transport.as_ref(),
                            ov.fallback_tx.as_ref(),
                            remote,
                            payload,
                        );
                    }
                }
                self.send_udp_raw_slice(remote, payload)
            }
            PathRoute::UdpRelay { relay_addr } => {
                let hdr = RelayHeader {
                    kind: RelayKind::Data,
                    flags: 0,
                    session_id,
                    role: relay.role,
                    auth_tag: relay.auth_tag,
                    expires_unix_sec: relay.expires_unix_sec,
                };
                self.send_udp_relay(relay_addr, &hdr, payload)
            }
            PathRoute::TcpTlsRelay => match &relay.tcp_tx {
                Some(tx) => tx.try_send(payload.to_vec()).is_ok(),
                None => false,
            },
        }
    }

    pub fn send_via_route(
        &self,
        session_id: SessionId,
        route: PathRoute,
        relay: &crate::path_manager::RelayRuntime,
        payload: Vec<u8>,
    ) -> bool {
        self.send_via_route_slice(session_id, route, relay, &payload)
    }

    fn deliver_quic_slice(&self, virtual_peer: SocketAddr, packet: &[u8]) {
        let waker = {
            let mut ring = self.inbound_ring.lock();
            let w = ring.push_slice(virtual_peer, packet);
            self.ring_len.store(ring.len, Ordering::Release);
            w
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Zero-copy batched direct-poll receive loop for a production OS `UdpTransport`.
    fn poll_direct_transport(
        &self,
        cx: &mut Context<'_>,
        transport: &dyn UdpTransport,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        count: &mut usize,
        max: usize,
    ) -> io::Result<()> {
        while *count < max {
            let base = *count;
            let n = match transport.poll_recv_direct(cx, &mut bufs[base..max], &mut meta[base..max])
            {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => {
                    if *count > 0 {
                        break;
                    }
                    return Err(e);
                }
                Poll::Pending => break,
            };

            let mut hot = self.path_manager.load_hot_routes();
            let now_ms = self.path_manager.coarse_now_ms();
            let mut write_idx = base;
            let mut pushed_to_ring = false;

            for i in 0..n {
                let src_idx = base + i;
                let m = meta[src_idx];
                if m.len == 0 {
                    continue;
                }

                // GRO coalesced multi-datagram buffer check
                if m.stride > 0 && m.len > m.stride {
                    let all_quic = {
                        let slice = &bufs[src_idx][..m.len];
                        (0..m.len)
                            .step_by(m.stride)
                            .all(|off| matches!(classify_packet(&slice[off..]), DemuxKind::Quic))
                    };
                    if all_quic {
                        if let Some(entry) = hot.lookup_direct_rx(m.addr) {
                            let segs = m.len.div_ceil(m.stride) as u64;
                            entry.stats.rx_packets.fetch_add(segs, Ordering::Relaxed);
                            entry.stats.last_rx_ms.store(now_ms, Ordering::Relaxed);
                            let sid = entry.session_id;
                            let vaddr = entry.rx_virtual_addr;
                            let needs_fb = entry.needs_fallback_route;
                            if needs_fb {
                                drop(hot);
                                self.path_manager.record_fallback_rx_route(
                                    sid,
                                    PathRoute::DirectUdp { remote: m.addr },
                                );
                                hot = self.path_manager.load_hot_routes();
                            }
                            if write_idx != src_idx {
                                copy_between_io_slices(bufs, src_idx, 0..m.len, write_idx);
                            }
                            meta[write_idx] = RecvMeta {
                                addr: vaddr,
                                len: m.len,
                                stride: m.stride,
                                ecn: None,
                                dst_ip: Some(self.virtual_local.ip()),
                            };
                            write_idx += 1;
                        }
                    } else {
                        // Mixed/relayed GRO buffer: demux each segment cleanly into control/ring.
                        drop(hot);
                        let mut off = 0;
                        while off < m.len {
                            let end = (off + m.stride).min(m.len);
                            self.handle_udp_rx(&bufs[src_idx][off..end], m.addr);
                            off = end;
                        }
                        hot = self.path_manager.load_hot_routes();
                        if self.ring_len.load(Ordering::Acquire) > 0 {
                            pushed_to_ring = true;
                        }
                    }
                    continue;
                }

                // Single datagram zero-copy demux
                let kind = classify_packet(&bufs[src_idx][..m.len]);
                match kind {
                    DemuxKind::Quic => {
                        if let Some(entry) = hot.lookup_direct_rx(m.addr) {
                            entry.stats.record_rx(now_ms);
                            let sid = entry.session_id;
                            let vaddr = entry.rx_virtual_addr;
                            let needs_fb = entry.needs_fallback_route;
                            if needs_fb {
                                drop(hot);
                                self.path_manager.record_fallback_rx_route(
                                    sid,
                                    PathRoute::DirectUdp { remote: m.addr },
                                );
                                hot = self.path_manager.load_hot_routes();
                            }
                            if write_idx != src_idx {
                                copy_between_io_slices(bufs, src_idx, 0..m.len, write_idx);
                            }
                            meta[write_idx] = RecvMeta {
                                addr: vaddr,
                                len: m.len,
                                stride: m.len,
                                ecn: None,
                                dst_ip: Some(self.virtual_local.ip()),
                            };
                            write_idx += 1;
                        } else {
                            trace!(
                                src = %m.addr,
                                len = m.len,
                                "dropped QUIC packet from unknown direct peer"
                            );
                        }
                    }
                    DemuxKind::UdpRelay => {
                        let parsed = decode_udp_relay_packet(&bufs[src_idx][..m.len])
                            .map(|(hdr, p)| (hdr, classify_packet(p)));
                        if let Ok((hdr, inner_kind)) = parsed {
                            match hdr.kind {
                                RelayKind::BindAck => {
                                    drop(hot);
                                    self.path_manager.mark_udp_relay_bound(hdr.session_id);
                                    if let Some(observed) =
                                        decode_observed_addr(&bufs[src_idx][RELAY_HEADER_LEN..m.len])
                                    {
                                        self.path_manager
                                            .record_relay_observed_addr(hdr.session_id, observed);
                                    }
                                    hot = self.path_manager.load_hot_routes();
                                    trace!(session = ?hdr.session_id, src = %m.addr, "P4 UDP relay bound");
                                }
                                RelayKind::Data => match inner_kind {
                                    DemuxKind::Quic => {
                                        if let Some(entry) = hot.lookup_relay_rx(&hdr.session_id) {
                                            if let Some(ref s) = entry.udp_relay_stats {
                                                s.record_rx(now_ms);
                                            }
                                            let vaddr = entry.rx_virtual_addr;
                                            let needs_fb = entry.needs_fallback_route;
                                            if needs_fb {
                                                drop(hot);
                                                self.path_manager.record_fallback_rx_route(
                                                    hdr.session_id,
                                                    PathRoute::UdpRelay { relay_addr: m.addr },
                                                );
                                                hot = self.path_manager.load_hot_routes();
                                            }
                                            let payload_len = m.len - RELAY_HEADER_LEN;
                                            if write_idx == src_idx {
                                                // In-place memmove to strip 48B RelayHeader (ZERO allocation!)
                                                bufs[src_idx]
                                                    .copy_within(RELAY_HEADER_LEN..m.len, 0);
                                            } else {
                                                copy_between_io_slices(
                                                    bufs,
                                                    src_idx,
                                                    RELAY_HEADER_LEN..m.len,
                                                    write_idx,
                                                );
                                            }
                                            meta[write_idx] = RecvMeta {
                                                addr: vaddr,
                                                len: payload_len,
                                                stride: payload_len,
                                                ecn: None,
                                                dst_ip: Some(self.virtual_local.ip()),
                                            };
                                            write_idx += 1;
                                        }
                                    }
                                    DemuxKind::PathControl => {
                                        drop(hot);
                                        self.handle_relayed_control(
                                            hdr.session_id,
                                            PathRoute::UdpRelay { relay_addr: m.addr },
                                            &bufs[src_idx][RELAY_HEADER_LEN..m.len],
                                        );
                                        hot = self.path_manager.load_hot_routes();
                                    }
                                    _ => {}
                                },
                                RelayKind::Bind => {}
                            }
                        }
                    }
                    DemuxKind::AddressProbe | DemuxKind::PathControl => {
                        drop(hot);
                        self.handle_control_udp_rx(&bufs[src_idx][..m.len], m.addr);
                        hot = self.path_manager.load_hot_routes();
                    }
                    DemuxKind::Unknown(_) => {}
                }
            }

            *count = write_idx;
            if pushed_to_ring {
                // Stop draining OS socket immediately so poll_recv delivers queued GRO relay packets
                // from inbound_ring right away without ever overflowing RING_SLOTS!
                break;
            }
        }
        Ok(())
    }

    fn send_quic_direct(
        &self,
        transport: &dyn UdpTransport,
        fallback_tx: Option<&mpsc::Sender<(SocketAddr, Vec<u8>)>>,
        bp_bit: u8,
        remote: SocketAddr,
        transmit: &Transmit<'_>,
    ) -> io::Result<()> {
        // Clear IP_ECN (ECT(0)) on outer UDP datagrams so ISP / CGNAT / Clash / VPN middleboxes
        // that silently blackhole ECT-marked UDP packets never stall handshake or data flow.
        let out_tx = Transmit {
            destination: remote,
            ecn: None,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        if let Some(res) = transport.try_send_transmit(&out_tx) {
            return match res {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.mark_backpressure(bp_bit);
                    Err(e)
                }
                Err(_) => Ok(()),
            };
        }

        // Non-GSO / simulated transport fallback: split GSO batch into individual datagrams
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let num_segs = transmit.contents.len().div_ceil(seg_size);
        if let Some(tx) = fallback_tx {
            if transport.try_send_to(&[], remote).is_none() && tx.capacity() < num_segs {
                self.mark_backpressure(BP_SIM);
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
        }
        for (idx, seg) in transmit.contents.chunks(seg_size).enumerate() {
            if let Some(res) = transport.try_send_to(seg, remote) {
                match res {
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if idx == 0 {
                            self.mark_backpressure(bp_bit);
                            return Err(e);
                        }
                        return Ok(());
                    }
                    Err(_) => continue,
                }
            }
            if let Some(tx) = fallback_tx {
                if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send((remote, seg.to_vec()))
                {
                    if idx == 0 {
                        self.mark_backpressure(BP_SIM);
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn send_quic_udp_relay(
        &self,
        relay_addr: SocketAddr,
        hdr: &RelayHeader,
        transmit: &Transmit<'_>,
    ) -> io::Result<()> {
        let (transport, fallback_tx, bp_bit) = match relay_addr {
            SocketAddr::V4(_) => (self.v4_transport.as_ref(), self.v4_tx.as_ref(), BP_V4),
            SocketAddr::V6(_) => match &self.v6_transport {
                Some(t) => (t.as_ref(), self.v6_tx.as_ref(), BP_V6),
                None => return Ok(()),
            },
        };

        let mut stack_buf = [0u8; RELAY_HEADER_LEN + MAX_DATAGRAM_PAYLOAD];
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let num_segs = transmit.contents.len().div_ceil(seg_size);
        if !transport.supports_direct_poll() {
            if let Some(tx) = fallback_tx {
                if tx.capacity() < num_segs {
                    self.mark_backpressure(BP_SIM);
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
            }
        }
        for (idx, seg) in transmit.contents.chunks(seg_size).enumerate() {
            let Ok(total) = encode_udp_relay_into(hdr, seg, &mut stack_buf) else {
                continue;
            };
            let out_tx = Transmit {
                destination: relay_addr,
                ecn: None,
                contents: &stack_buf[..total],
                segment_size: None,
                src_ip: None,
            };
            if let Some(res) = transport.try_send_transmit(&out_tx) {
                match res {
                    Ok(()) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // Never report WouldBlock after segments 0..idx were already sent on the wire!
                        if idx == 0 {
                            self.mark_backpressure(bp_bit);
                            return Err(e);
                        }
                        return Ok(());
                    }
                    Err(_) => continue,
                }
            }
            if let Some(tx) = fallback_tx {
                if let Err(mpsc::error::TrySendError::Full(_)) =
                    tx.try_send((relay_addr, stack_buf[..total].to_vec()))
                {
                    if idx == 0 {
                        self.mark_backpressure(BP_SIM);
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct MuxPoller {
    mux: Arc<MuxSocket>,
}

impl UdpPoller for MuxPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mask = self.mux.backpressure_mask.load(Ordering::Acquire);
        if mask == 0 {
            return Poll::Ready(Ok(()));
        }

        if (mask & BP_V4) != 0 {
            ready!(self.mux.v4_transport.poll_send_ready(cx))?;
            self.mux.backpressure_mask.fetch_and(!BP_V4, Ordering::AcqRel);
        }

        if (mask & BP_V6) != 0 {
            if let Some(ref v6) = self.mux.v6_transport {
                ready!(v6.poll_send_ready(cx))?;
            }
            self.mux.backpressure_mask.fetch_and(!BP_V6, Ordering::AcqRel);
        }

        if (mask & BP_PROMOTED) != 0 {
            let promoted = self.mux.session_direct_transports.load();
            for entry in promoted.iter() {
                if entry.transport.supports_direct_poll() {
                    ready!(entry.transport.poll_send_ready(cx))?;
                }
            }
            self.mux
                .backpressure_mask
                .fetch_and(!BP_PROMOTED, Ordering::AcqRel);
        }

        if (mask & BP_TCP) != 0 && !self.mux.path_manager.any_session_routing_tcp() {
            // Active route already upgraded off P5 TCP/TLS; clear stale TCP backpressure immediately!
            self.mux.clear_backpressure(BP_TCP);
        }

        if (self.mux.backpressure_mask.load(Ordering::Acquire) & (BP_TCP | BP_SIM)) != 0 {
            let mut wakers = self.mux.tx_backpressure_wakers.lock();
            if (self.mux.backpressure_mask.load(Ordering::Acquire) & (BP_TCP | BP_SIM)) != 0 {
                if !wakers.iter().any(|w| w.will_wake(cx.waker())) {
                    wakers.push(cx.waker().clone());
                }
                return Poll::Pending;
            }
        }

        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for MuxSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MuxPoller { mux: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let hot = self.path_manager.load_hot_routes();
        let Some(entry) = hot.resolve_outbound(transmit.destination) else {
            // No route ready yet — QUIC will naturally retransmit after pacing/PTO.
            return Ok(());
        };
        entry.record_tx(self.path_manager.coarse_now_ms());

        match entry.route {
            PathRoute::DirectUdp { remote } => {
                if remote.is_ipv4() && self.has_session_direct.load(Ordering::Relaxed) {
                    let list = self.session_direct_transports.load();
                    if let Some(ov) = list.iter().find(|e| e.session_id == entry.session_id) {
                        return self.send_quic_direct(
                            ov.transport.as_ref(),
                            ov.fallback_tx.as_ref(),
                            BP_PROMOTED,
                            remote,
                            transmit,
                        );
                    }
                }
                match remote {
                    SocketAddr::V4(_) => self.send_quic_direct(
                        self.v4_transport.as_ref(),
                        self.v4_tx.as_ref(),
                        BP_V4,
                        remote,
                        transmit,
                    ),
                    SocketAddr::V6(_) => match &self.v6_transport {
                        Some(t) => self.send_quic_direct(
                            t.as_ref(),
                            self.v6_tx.as_ref(),
                            BP_V6,
                            remote,
                            transmit,
                        ),
                        None => Ok(()),
                    },
                }
            }
            PathRoute::UdpRelay { relay_addr } => {
                let hdr = RelayHeader {
                    kind: RelayKind::Data,
                    flags: 0,
                    session_id: entry.session_id,
                    role: entry.relay_meta.role,
                    auth_tag: entry.relay_meta.auth_tag,
                    expires_unix_sec: entry.relay_meta.expires_unix_sec,
                };
                self.send_quic_udp_relay(relay_addr, &hdr, transmit)
            }
            PathRoute::TcpTlsRelay => {
                if let Some(ref tx) = entry.tcp_tx {
                    let seg_size = transmit
                        .segment_size
                        .unwrap_or(transmit.contents.len())
                        .max(1);
                    let num_segs = transmit.contents.len().div_ceil(seg_size);
                    // Atomic capacity check: NEVER enqueue a partial GSO Transmit and return WouldBlock!
                    // Otherwise Quinn retries the entire batch from segment 0 forever (P5 livelock).
                    let needed = num_segs.min(tx.max_capacity());
                    if tx.capacity() < needed {
                        self.mark_backpressure(BP_TCP);
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    for (idx, seg) in transmit.contents.chunks(seg_size).enumerate() {
                        match tx.try_send(seg.to_vec()) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                self.mark_backpressure(BP_TCP);
                                if idx == 0 {
                                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                                }
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                }
                Ok(())
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.endpoint_polling.store(true, Ordering::Relaxed);
        let max = bufs.len().min(meta.len());
        if max == 0 {
            return Poll::Ready(Ok(0));
        }

        let mut count = 0usize;

        loop {
            // 1. Drain fixed-slot ring buffer first (P5 TCP relay, simulated transports, & mixed GRO).
            // Zero lock overhead on production direct UDP / P4 UDP relay paths when ring_len == 0!
            if self.ring_len.load(Ordering::Acquire) > 0 {
                let mut ring = self.inbound_ring.lock();
                while count < max {
                    let Some((peer_addr, n)) = ring.pop_into(&mut bufs[count]) else {
                        break;
                    };
                    meta[count] = RecvMeta {
                        addr: peer_addr,
                        len: n,
                        stride: n,
                        ecn: None,
                        dst_ip: Some(self.virtual_local.ip()),
                    };
                    count += 1;
                }
                self.ring_len.store(ring.len, Ordering::Release);
            }

            // 2. Direct zero-copy batched poll of production OS IPv4 UDP socket
            if count < max && self.v4_transport.supports_direct_poll() {
                if let Err(e) = self.poll_direct_transport(
                    cx,
                    self.v4_transport.as_ref(),
                    bufs,
                    meta,
                    &mut count,
                    max,
                ) {
                    return Poll::Ready(Err(e));
                }
            }

            // 3. Direct zero-copy batched poll of production OS IPv6 UDP socket
            if count < max {
                if let Some(ref v6) = self.v6_transport {
                    if v6.supports_direct_poll() {
                        if let Err(e) =
                            self.poll_direct_transport(cx, v6.as_ref(), bufs, meta, &mut count, max)
                        {
                            return Poll::Ready(Err(e));
                        }
                    }
                }
            }

            // 4. Direct zero-copy batched poll of any promoted Birthday ephemeral OS sockets
            let gen_before = self.promoted_gen.load(Ordering::Acquire);
            if count < max && self.has_session_direct.load(Ordering::Acquire) {
                let promoted = self.session_direct_transports.load();
                for entry in promoted.iter() {
                    if count >= max {
                        break;
                    }
                    if entry.transport.supports_direct_poll() {
                        if let Err(e) = self.poll_direct_transport(
                            cx,
                            entry.transport.as_ref(),
                            bufs,
                            meta,
                            &mut count,
                            max,
                        ) {
                            return Poll::Ready(Err(e));
                        }
                    }
                }
            }

            // 5. If a mixed/relayed GRO buffer just pushed packets into inbound_ring, drain them immediately.
            if count < max && self.ring_len.load(Ordering::Acquire) > 0 {
                let mut ring = self.inbound_ring.lock();
                while count < max {
                    let Some((peer_addr, n)) = ring.pop_into(&mut bufs[count]) else {
                        break;
                    };
                    meta[count] = RecvMeta {
                        addr: peer_addr,
                        len: n,
                        stride: n,
                        ecn: None,
                        dst_ip: Some(self.virtual_local.ip()),
                    };
                    count += 1;
                }
                self.ring_len.store(ring.len, Ordering::Release);
            }

            if count > 0 {
                return Poll::Ready(Ok(count));
            }

            // Register waker on the ring buffer (re-checking ring + promoted_gen under lock
            // to eliminate all lost-wakeup races with P5 RX, simulators, or Birthday promotion).
            let mut ring = self.inbound_ring.lock();
            if ring.len > 0 {
                while count < max {
                    let Some((peer_addr, n)) = ring.pop_into(&mut bufs[count]) else {
                        break;
                    };
                    meta[count] = RecvMeta {
                        addr: peer_addr,
                        len: n,
                        stride: n,
                        ecn: None,
                        dst_ip: Some(self.virtual_local.ip()),
                    };
                    count += 1;
                }
                self.ring_len.store(ring.len, Ordering::Release);
                return Poll::Ready(Ok(count));
            }
            if self.promoted_gen.load(Ordering::Acquire) != gen_before {
                drop(ring);
                continue;
            }
            ring.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.virtual_local)
    }

    fn max_transmit_segments(&self) -> usize {
        self.v4_transport.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.v4_transport.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.v4_transport.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_quic_ring_reuses_slots_without_reallocation() {
        let mut ring = FixedQuicRing::new(4);
        let peer: SocketAddr = "198.18.0.2:20000".parse().unwrap();
        let initial_ptrs: Vec<*const u8> = ring.slots.iter().map(|s| s.data.as_ptr()).collect();

        let mut out = [0u8; 256];
        for round in 0..32u8 {
            let payload = [round; 128];
            let _ = ring.push_slice(peer, &payload);
            let (p, n) = ring.pop_into(&mut out).expect("slot");
            assert_eq!(p, peer);
            assert_eq!(n, 128);
            assert_eq!(&out[..n], &payload);
        }

        // Underlying Vec buffers must stay at their exact pre-allocated heap addresses.
        let after_ptrs: Vec<*const u8> = ring.slots.iter().map(|s| s.data.as_ptr()).collect();
        assert_eq!(initial_ptrs, after_ptrs);
    }

    #[tokio::test]
    async fn mux_socket_propagates_would_block_and_poller_wakes_on_capacity() {
        use crate::path_manager::RelayRuntime;
        use crate::transport::RealUdpTransport;
        use p2p_proto::crypto::SessionKey;
        use std::future::poll_fn;

        let pm = PathManager::new(Duration::from_secs(3));
        let v4 = RealUdpTransport::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let mux = MuxSocket::new(v4, None, Arc::clone(&pm)).unwrap();

        let sid = SessionId::random();
        let key = SessionKey::random();
        let (tcp_tx, mut tcp_rx) = mpsc::channel::<Vec<u8>>(1);
        let relay = RelayRuntime {
            role: RelayRole::Initiator,
            auth_tag: [0u8; 16],
            expires_unix_sec: 9_999_999_999,
            relay_udp_addr: None,
            relay_tcp_addr: Some("127.0.0.1:4433".parse().unwrap()),
            udp_bound: false,
            tcp_bound: true,
            tcp_tx: Some(tcp_tx),
        };
        let reg = pm.register_session(
            sid,
            key,
            true,
            NatMappingKind::Unknown,
            NatMappingKind::Unknown,
            &[],
            &[],
            relay,
        );
        pm.on_punch_pong(sid, PathRoute::TcpTlsRelay, 1);

        let tx1 = Transmit {
            destination: reg.virtual_addr,
            ecn: None,
            contents: b"\x40pkt1",
            segment_size: None,
            src_ip: None,
        };
        // First send fills the 1-slot channel
        assert!(mux.try_send(&tx1).is_ok());

        // Second send MUST propagate genuine io::ErrorKind::WouldBlock (never silently drop!)
        let err = mux.try_send(&tx1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        // MuxPoller MUST return Poll::Pending while backpressured
        let mut poller = Arc::clone(&mux).create_io_poller();
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(poller.as_mut().poll_writable(&mut cx).is_pending());

        // Drain channel and clear backpressure -> MuxPoller immediately becomes Ready!
        let _ = tcp_rx.recv().await.unwrap();
        mux.clear_backpressure(BP_TCP);
        poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        assert!(mux.try_send(&tx1).is_ok());
    }

    #[tokio::test]
    async fn p5_multi_segment_gso_is_atomic_and_clears_bp_when_upgraded_off_tcp() {
        use crate::path_manager::RelayRuntime;
        use crate::transport::RealUdpTransport;
        use p2p_proto::crypto::SessionKey;
        use p2p_proto::priority::Candidate;
        use std::future::poll_fn;

        let pm = PathManager::new(Duration::from_secs(3));
        let v4 = RealUdpTransport::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let mux = MuxSocket::new(v4, None, Arc::clone(&pm)).unwrap();

        let sid = SessionId::random();
        let key = SessionKey::random();
        // Channel capacity = 4; pre-fill 2 slots so only 2 remain.
        let (tcp_tx, mut tcp_rx) = mpsc::channel::<Vec<u8>>(4);
        tcp_tx.try_send(b"pre1".to_vec()).unwrap();
        tcp_tx.try_send(b"pre2".to_vec()).unwrap();

        let direct_addr: SocketAddr = "127.0.0.1:49999".parse().unwrap();
        let relay = RelayRuntime {
            role: RelayRole::Initiator,
            auth_tag: [0u8; 16],
            expires_unix_sec: 9_999_999_999,
            relay_udp_addr: None,
            relay_tcp_addr: Some("127.0.0.1:4433".parse().unwrap()),
            udp_bound: false,
            tcp_bound: true,
            tcp_tx: Some(tcp_tx),
        };
        let reg = pm.register_session(
            sid,
            key,
            true,
            NatMappingKind::EndpointIndependent,
            NatMappingKind::EndpointIndependent,
            &[Candidate::new(direct_addr, PathPriority::LanDirect)],
            &[],
            relay,
        );
        pm.on_punch_pong(sid, PathRoute::TcpTlsRelay, 1);

        // 4-segment GSO Transmit (each 6 bytes = 24 bytes total) against only 2 free slots:
        // MUST reject atomically with WouldBlock and enqueue ZERO partial frames (no livelock!).
        let gso_payload = b"@seg00@seg01@seg02@seg03";
        let gso_tx = Transmit {
            destination: reg.virtual_addr,
            ecn: None,
            contents: gso_payload,
            segment_size: Some(6),
            src_ip: None,
        };
        let err = mux.try_send(&gso_tx).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        // Exactly the 2 pre-filled items remain; 0 partial segments were pushed!
        assert_eq!(tcp_rx.recv().await.unwrap(), b"pre1");
        assert_eq!(tcp_rx.recv().await.unwrap(), b"pre2");
        assert!(tcp_rx.try_recv().is_err());

        // Now all 4 slots are free -> atomic 4-segment GSO send succeeds in order!
        mux.clear_backpressure(BP_TCP);
        assert!(mux.try_send(&gso_tx).is_ok());
        assert_eq!(tcp_rx.recv().await.unwrap(), b"@seg00");
        assert_eq!(tcp_rx.recv().await.unwrap(), b"@seg01");
        assert_eq!(tcp_rx.recv().await.unwrap(), b"@seg02");
        assert_eq!(tcp_rx.recv().await.unwrap(), b"@seg03");

        // Now mark BP_TCP again, then upgrade route P5 -> P0 Direct:
        // MuxPoller MUST clear stale BP_TCP and immediately become Ready without waiting on TCP!
        mux.mark_backpressure(BP_TCP);
        let mut poller = Arc::clone(&mux).create_io_poller();
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(poller.as_mut().poll_writable(&mut cx).is_pending());

        pm.on_punch_pong(sid, PathRoute::DirectUdp { remote: direct_addr }, 2);
        poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
    }
}
