use crate::transport::{BoxFuture, UdpTransport};
use parking_lot::RwLock;
use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

/// Disjoint port-block allocator for simulated `SymmetricSequential` NAT boxes (12_000..29_000),
/// strictly outside Linux (32768..60999), macOS/Windows (49152..65535), and Birthday Paradox
/// ephemeral ranges so parallel E2E tests never collide and corrupt sequential stride parity.
static NEXT_SYM_SEQ_BLOCK: AtomicU16 = AtomicU16::new(12_000);
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// RFC-faithful NAT & firewall behaviors backed by real OS UDP sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatProfile {
    /// No NAT filtering — any external host can reach the mapped UDP port directly.
    PublicDirect,
    /// Full Cone NAT — once any outbound packet is sent, any external host may send back.
    FullCone,
    /// Address-Restricted Cone NAT — fixed WAN port; permits inbound packets from ANY port
    /// of an external peer IP once we have sent at least one outbound packet to that peer IP.
    AddressRestrictedCone,
    /// Port-Restricted Cone NAT — fixed WAN port, but only (ip, port) pairs we have sent to may reply.
    PortRestrictedCone,
    /// Symmetric NAT (random port allocation in Linux ephemeral range 32768..=60999) — allocates a
    /// brand-new unpredictable WAN port for every distinct destination (ip, port) AND enforces
    /// strict port-restricted filtering.
    Symmetric,
    /// Symmetric NAT with custom random ephemeral port range `[range_min..=range_max]`.
    SymmetricRandomRange { range_min: u16, range_max: u16 },
    /// Sequential-port Symmetric NAT — allocates a new WAN port for each distinct destination
    /// at a fixed linear stride (+stride), common in carrier/enterprise NATs.
    SymmetricSequential { stride: u16 },
    /// Enterprise firewall blocking 100% of UDP traffic (forces P5 TCP/TLS Relay).
    UdpBlocked,
}

/// Live fault-injection controls to test mid-session promotion (P4 -> P3), failover (P3 -> P4/P5),
/// WAN latency, packet loss, and CGNAT background port drift.
#[derive(Debug, Default)]
pub struct NatFaultControls {
    /// Drops all direct peer UDP packets (any destination not in `server_addrs`) when true.
    pub block_direct_peers: AtomicBool,
    /// Drops ALL UDP packets (both direct and UDP relay) when true.
    pub block_all_udp: AtomicBool,
    /// Optional artificial one-way latency (ms) injected on direct peer UDP packets.
    pub direct_delay_ms: AtomicU64,
    /// Optional artificial packet loss percentage (0..=100) on direct peer UDP packets.
    pub direct_loss_pct: AtomicU64,
    /// Simulated background CGNAT port allocations consumed before the first direct peer mapping
    /// on `SymmetricSequential` NATs (in stride units).
    pub sym_initial_drift_steps: AtomicU64,
}

/// Lightweight ephemeral WAN UDP socket behind a simulated Symmetric NAT box
/// (used by Birthday Paradox multi-socket hole punching).
struct SimEphemeralNatSocket {
    socket: UdpSocket,
    lan_addr: SocketAddr,
    allowed_dst: RwLock<Option<SocketAddr>>,
    controls: Arc<NatFaultControls>,
}

impl UdpTransport for SimEphemeralNatSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.lan_addr)
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: SocketAddr) -> BoxFuture<'a, io::Result<usize>> {
        let data = buf.to_vec();
        Box::pin(async move {
            if self.controls.block_all_udp.load(Ordering::Relaxed)
                || self.controls.block_direct_peers.load(Ordering::Relaxed)
            {
                return Ok(data.len());
            }
            let loss = self.controls.direct_loss_pct.load(Ordering::Relaxed);
            if loss > 0 && (rand::random::<u64>() % 100) < loss {
                return Ok(data.len());
            }
            let delay = self.controls.direct_delay_ms.load(Ordering::Relaxed);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            {
                let mut guard = self.allowed_dst.write();
                if guard.is_none() {
                    *guard = Some(target);
                }
            }
            self.socket.send_to(&data, target).await
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            loop {
                let (n, src) = match self.socket.recv_from(buf).await {
                    Ok(v) => v,
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(err) => return Err(err),
                };
                if self.controls.block_all_udp.load(Ordering::Relaxed)
                    || self.controls.block_direct_peers.load(Ordering::Relaxed)
                {
                    continue;
                }
                // Strict Symmetric NAT filtering: only accept packets from the exact pinned destination.
                if *self.allowed_dst.read() == Some(src) {
                    return Ok((n, src));
                }
            }
        })
    }
}

/// In-process stateful NAT / firewall box implementing `UdpTransport`.
pub struct SimNatTransport {
    profile: NatProfile,
    /// Synthetic internal LAN address of the peer behind this NAT.
    lan_addr: SocketAddr,
    /// Primary WAN UDP socket (used by PublicDirect, FullCone, AddressRestrictedCone, PortRestrictedCone).
    primary_wan: Arc<UdpSocket>,
    primary_wan_addr: SocketAddr,
    /// For PortRestrictedCone: set of external SocketAddrs this peer has sent a packet to.
    allowed_peers: Arc<RwLock<HashSet<SocketAddr>>>,
    /// For FullCone: becomes true after the first outbound packet.
    any_outbound_sent: Arc<AtomicBool>,
    /// For AddressRestrictedCone on loopback: becomes true after sending to any non-server peer.
    peer_outbound_sent: Arc<AtomicBool>,
    /// For Symmetric NAT: per-destination dedicated WAN socket.
    sym_sockets: Arc<tokio::sync::Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>>,
    /// Next sequential port cursor for SymmetricSequential profile.
    next_seq_port: Arc<tokio::sync::Mutex<u16>>,
    /// Server UDP addresses (probe + UDP relay) exempted from `block_direct_peers`.
    server_addrs: Arc<HashSet<SocketAddr>>,
    controls: Arc<NatFaultControls>,
    rx_chan: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    tx_chan: mpsc::Sender<(Vec<u8>, SocketAddr)>,
}

impl SimNatTransport {
    pub async fn new(
        profile: NatProfile,
        lan_addr: SocketAddr,
        server_addrs: Vec<SocketAddr>,
        controls: Arc<NatFaultControls>,
    ) -> io::Result<Arc<Self>> {
        let primary_wan =
            Arc::new(UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?);
        let primary_wan_addr = primary_wan.local_addr()?;
        let allowed_peers = Arc::new(RwLock::new(HashSet::new()));
        let any_outbound_sent = Arc::new(AtomicBool::new(false));
        let peer_outbound_sent = Arc::new(AtomicBool::new(false));
        let server_set: Arc<HashSet<SocketAddr>> = Arc::new(server_addrs.into_iter().collect());
        let (tx_chan, rx_chan) = mpsc::channel::<(Vec<u8>, SocketAddr)>(2048);

        // Spawn ingress reader on primary WAN socket (for PublicDirect & Cone NAT profiles).
        if !matches!(
            profile,
            NatProfile::Symmetric
                | NatProfile::SymmetricRandomRange { .. }
                | NatProfile::SymmetricSequential { .. }
                | NatProfile::UdpBlocked
        ) {
            let sock = Arc::clone(&primary_wan);
            let allowed = Arc::clone(&allowed_peers);
            let any_sent = Arc::clone(&any_outbound_sent);
            let peer_sent = Arc::clone(&peer_outbound_sent);
            let servers = Arc::clone(&server_set);
            let ctrl = Arc::clone(&controls);
            let tx = tx_chan.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let (n, src) = match sock.recv_from(&mut buf).await {
                        Ok(v) => v,
                        Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                        Err(_) => break,
                    };
                    if ctrl.block_all_udp.load(Ordering::Relaxed) {
                        continue;
                    }
                    let is_server = servers.contains(&src);
                    if !is_server && ctrl.block_direct_peers.load(Ordering::Relaxed) {
                        continue;
                    }
                    let permitted = match profile {
                        NatProfile::PublicDirect => true,
                        NatProfile::FullCone => any_sent.load(Ordering::Relaxed),
                        NatProfile::AddressRestrictedCone => {
                            if is_server {
                                allowed.read().contains(&src)
                            } else {
                                peer_sent.load(Ordering::Relaxed)
                            }
                        }
                        NatProfile::PortRestrictedCone => allowed.read().contains(&src),
                        NatProfile::Symmetric
                        | NatProfile::SymmetricRandomRange { .. }
                        | NatProfile::SymmetricSequential { .. }
                        | NatProfile::UdpBlocked => false,
                    };
                    if permitted {
                        let _ = tx.try_send((buf[..n].to_vec(), src));
                    }
                }
            });
        }

        Ok(Arc::new(Self {
            profile,
            lan_addr,
            primary_wan,
            primary_wan_addr,
            allowed_peers,
            any_outbound_sent,
            peer_outbound_sent,
            sym_sockets: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            next_seq_port: Arc::new(tokio::sync::Mutex::new(0)),
            server_addrs: server_set,
            controls,
            rx_chan: tokio::sync::Mutex::new(rx_chan),
            tx_chan,
        }))
    }

    pub fn wan_addr(&self) -> SocketAddr {
        self.primary_wan_addr
    }

    pub fn controls(&self) -> &Arc<NatFaultControls> {
        &self.controls
    }

    fn random_port_range(&self) -> (u16, u16) {
        match self.profile {
            NatProfile::SymmetricRandomRange { range_min, range_max } => {
                let lo = range_min.max(1024);
                (lo, range_max.max(lo))
            }
            // Default Symmetric profile models Linux conntrack ephemeral port range.
            _ => (32768, 60999),
        }
    }

    async fn bind_random_in_range(lo: u16, hi: u16) -> io::Result<UdpSocket> {
        for _ in 0..32 {
            let port: u16 = rand::thread_rng().gen_range(lo..=hi);
            if let Ok(s) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await {
                return Ok(s);
            }
        }
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await
    }

    async fn get_or_create_sym_socket(&self, dst: SocketAddr) -> io::Result<Arc<UdpSocket>> {
        let mut map = self.sym_sockets.lock().await;
        if let Some(sock) = map.get(&dst) {
            return Ok(Arc::clone(sock));
        }
        let is_server = self.server_addrs.contains(&dst);
        let raw_sock = match self.profile {
            NatProfile::SymmetricSequential { stride } => {
                let mut cursor = self.next_seq_port.lock().await;
                let step = stride.max(1);
                if *cursor == 0 {
                    // Reserve a disjoint 250-port block in 12_000..29_000 so parallel tests
                    // (including 256-socket Birthday Paradox rounds in 32768..60999) never collide.
                    let mut chosen = None;
                    for _ in 0..32 {
                        let raw = NEXT_SYM_SEQ_BLOCK.fetch_add(250, Ordering::Relaxed);
                        let base = 12_000 + (raw.wrapping_sub(12_000) % 16_000);
                        if let Ok(s) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base)).await {
                            *cursor = base.saturating_add(step);
                            chosen = Some(s);
                            break;
                        }
                    }
                    match chosen {
                        Some(s) => s,
                        None => UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?,
                    }
                } else {
                    // Simulate background CGNAT traffic consuming ports right before the first direct peer mapping.
                    if !is_server {
                        let drift = self.controls.sym_initial_drift_steps.swap(0, Ordering::Relaxed);
                        if drift > 0 {
                            *cursor = cursor.saturating_add((drift as u16).saturating_mul(step));
                        }
                    }
                    let mut bound = None;
                    let mut p = *cursor;
                    for _ in 0..16 {
                        if let Ok(s) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)).await {
                            *cursor = p.saturating_add(step);
                            bound = Some(s);
                            break;
                        }
                        // Advance by exact stride on any external collision to preserve stride parity.
                        p = p.saturating_add(step);
                    }
                    match bound {
                        Some(s) => s,
                        None => UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?,
                    }
                }
            }
            NatProfile::Symmetric | NatProfile::SymmetricRandomRange { .. } => {
                let (lo, hi) = self.random_port_range();
                // Bind a widely-spaced random ephemeral port so linear prediction cannot accidentally collide.
                let mut bound = None;
                for _ in 0..32 {
                    let port: u16 = rand::thread_rng().gen_range(lo..=hi);
                    let far_from_existing = map.values().all(|s| {
                        s.local_addr()
                            .map(|a| a.port().abs_diff(port) > 200)
                            .unwrap_or(true)
                    });
                    if far_from_existing {
                        if let Ok(s) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await {
                            bound = Some(s);
                            break;
                        }
                    }
                }
                match bound {
                    Some(s) => s,
                    None => Self::bind_random_in_range(lo, hi).await?,
                }
            }
            _ => UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?,
        };
        let sock = Arc::new(raw_sock);
        let sock_reader = Arc::clone(&sock);
        let tx = self.tx_chan.clone();
        let ctrl = Arc::clone(&self.controls);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, src) = match sock_reader.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                };
                if ctrl.block_all_udp.load(Ordering::Relaxed) {
                    continue;
                }
                if !is_server && ctrl.block_direct_peers.load(Ordering::Relaxed) {
                    continue;
                }
                // Symmetric NAT: strictly only accepts replies from the exact destination this port mapped to!
                if src == dst {
                    let _ = tx.try_send((buf[..n].to_vec(), src));
                }
            }
        });
        map.insert(dst, Arc::clone(&sock));
        Ok(sock)
    }
}

impl UdpTransport for SimNatTransport {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.lan_addr)
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: SocketAddr) -> BoxFuture<'a, io::Result<usize>> {
        let data = buf.to_vec();
        Box::pin(async move {
            if self.profile == NatProfile::UdpBlocked
                || self.controls.block_all_udp.load(Ordering::Relaxed)
            {
                return Ok(data.len()); // Silent firewall drop
            }

            let is_server = self.server_addrs.contains(&target);
            if !is_server && self.controls.block_direct_peers.load(Ordering::Relaxed) {
                return Ok(data.len()); // Simulated direct path blocked
            }

            if !is_server {
                let loss = self.controls.direct_loss_pct.load(Ordering::Relaxed);
                if loss > 0 && (rand::random::<u64>() % 100) < loss {
                    return Ok(data.len());
                }
                let delay = self.controls.direct_delay_ms.load(Ordering::Relaxed);
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }

            match self.profile {
                NatProfile::PublicDirect
                | NatProfile::FullCone
                | NatProfile::AddressRestrictedCone
                | NatProfile::PortRestrictedCone => {
                    self.any_outbound_sent.store(true, Ordering::Relaxed);
                    if !is_server {
                        self.peer_outbound_sent.store(true, Ordering::Relaxed);
                    }
                    self.allowed_peers.write().insert(target);
                    self.primary_wan.send_to(&data, target).await
                }
                NatProfile::Symmetric
                | NatProfile::SymmetricRandomRange { .. }
                | NatProfile::SymmetricSequential { .. } => {
                    let sock = self.get_or_create_sym_socket(target).await?;
                    sock.send_to(&data, target).await
                }
                NatProfile::UdpBlocked => Ok(data.len()),
            }
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx_chan.lock().await;
            let Some((pkt, src)) = rx.recv().await else {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "sim nat closed"));
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, src))
        })
    }

    fn spawn_ephemeral(&self) -> BoxFuture<'_, io::Result<Option<Arc<dyn UdpTransport>>>> {
        Box::pin(async move {
            if !matches!(
                self.profile,
                NatProfile::Symmetric | NatProfile::SymmetricRandomRange { .. }
            ) {
                return Ok(None);
            }
            let (lo, hi) = self.random_port_range();
            let socket = Self::bind_random_in_range(lo, hi).await?;
            let eph_port = socket.local_addr()?.port();
            let lan_addr = SocketAddr::new(self.lan_addr.ip(), eph_port);
            Ok(Some(Arc::new(SimEphemeralNatSocket {
                socket,
                lan_addr,
                allowed_dst: RwLock::new(None),
                controls: Arc::clone(&self.controls),
            }) as Arc<dyn UdpTransport>))
        })
    }
}

/// Helper to create a clean default `NatFaultControls`.
pub fn new_fault_controls() -> Arc<NatFaultControls> {
    Arc::new(NatFaultControls::default())
}

/// Dummy helper so tests can easily build synthetic private LAN addresses.
pub fn fake_lan_addr(last_octet: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 100, last_octet)), port)
}
