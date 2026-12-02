use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use tokio::io::{Interest, ReadBuf};
use tokio::net::UdpSocket;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Target OS UDP socket buffer size (4 MiB) to absorb high-FPS video bursts without kernel drops
/// (Windows defaults to only 64 KiB, which overflows on a single large video frame).
const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Compact socket buffer size (32 KiB) for short-lived Birthday Paradox ephemeral punch sockets
/// so spawning 256 temporary sockets consumes minimal kernel memory until one wins promotion.
const EPHEMERAL_UDP_BUF_BYTES: usize = 32 * 1024;

/// Cap per-call UDP GSO burst to 8 segments (cuts syscalls by ~87.5% on high-bitrate video
/// while minimizing micro-burst bufferbloat on home routers / CGNATs / P4 relays and ensuring
/// a single GSO Transmit always fits well inside one P5 TLS write batch).
pub const MAX_GSO_BURST_SEGMENTS: usize = 8;

/// Returns true if an I/O error is EMSGSIZE / WSAEMSGSIZE (normal during QUIC PMTUD probing).
#[inline]
fn is_msg_too_big(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(10040) // WSAEMSGSIZE
    }
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(90) // EMSGSIZE
    }
    #[cfg(target_os = "macos")]
    {
        err.raw_os_error() == Some(40) // EMSGSIZE
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}

/// On Windows, disable `SIO_UDP_CONNRESET` on unconnected UDP sockets so ICMP Port Unreachable
/// replies during NAT hole-punching / port-prediction bursts never poison `recv_from` / `send_to`
/// with spurious `WSAECONNRESET (10054)` errors.
#[cfg(windows)]
fn disable_udp_connreset(sock: &Socket) {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawSocket;

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
            lp_completion_routine: *const c_void,
        ) -> i32;
    }

    let mut enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            sock.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&mut enable as *mut u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
    }
}

#[cfg(not(windows))]
fn disable_udp_connreset(_sock: &Socket) {}

/// Abstraction over a UDP datagram socket so production uses real OS UDP sockets
/// (with zero-allocation `poll_recv_direct`, GSO/GRO via `quinn::udp::UdpSocketState`,
/// and real kernel write backpressure) while automated tests can inject stateful NAT /
/// firewall / packet-loss routers.
pub trait UdpTransport: Send + Sync + 'static {
    fn local_addr(&self) -> io::Result<SocketAddr>;

    fn send_to<'a>(&'a self, buf: &'a [u8], target: SocketAddr) -> BoxFuture<'a, io::Result<usize>>;

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>>;

    /// Optional zero-allocation synchronous non-blocking send fast path.
    /// Returns `Some(Ok(n))` / `Some(Err(e))` if supported directly (e.g. OS `UdpSocket`),
    /// or `None` if callers should fall back to the async `send_to` pump.
    fn try_send_to(&self, _buf: &[u8], _target: SocketAddr) -> Option<io::Result<usize>> {
        None
    }

    /// Optional zero-allocation synchronous non-blocking recv fast path.
    fn try_recv_from(&self, _buf: &mut [u8]) -> Option<io::Result<(usize, SocketAddr)>> {
        None
    }

    /// Optional zero-allocation polled recv_from (no `BoxFuture` heap allocation).
    fn poll_recv_from(
        &self,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
    ) -> Option<Poll<io::Result<(usize, SocketAddr)>>> {
        None
    }

    /// Returns `true` if this transport supports zero-copy batched `poll_recv_direct` and
    /// `try_send_transmit` (production OS sockets). When `true`, `MuxSocket` bypasses
    /// background recv/send pump tasks and polls the OS socket directly inside `AsyncUdpSocket`.
    fn supports_direct_poll(&self) -> bool {
        false
    }

    /// Zero-copy batched/GRO receive directly into Quinn's `bufs` and `meta`.
    /// Only called when `supports_direct_poll()` returns `true`.
    fn poll_recv_direct(
        &self,
        _cx: &mut Context<'_>,
        _bufs: &mut [IoSliceMut<'_>],
        _meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    /// Zero-copy GSO-capable non-blocking send via `quinn::udp::UdpSocketState`.
    /// Propagates genuine `io::ErrorKind::WouldBlock` for real Quinn pacing/backpressure.
    fn try_send_transmit(&self, _transmit: &Transmit<'_>) -> Option<io::Result<()>> {
        None
    }

    /// Polls kernel socket writability after `try_send_transmit` / `try_send_to` returned `WouldBlock`.
    fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Maximum GSO transmit segments supported by the underlying socket.
    fn max_transmit_segments(&self) -> usize {
        1
    }

    /// Maximum GRO receive segments supported by the underlying socket.
    fn max_receive_segments(&self) -> usize {
        1
    }

    /// Whether IP fragmentation may occur on outgoing datagrams.
    fn may_fragment(&self) -> bool {
        false
    }

    /// Spawns a fresh ephemeral IPv4 UDP socket behind the same NAT/firewall context
    /// (used by Birthday Paradox multi-socket NAT hole punching on Symmetric-Random NATs).
    fn spawn_ephemeral(&self) -> BoxFuture<'_, io::Result<Option<Arc<dyn UdpTransport>>>> {
        Box::pin(async { Ok(None) })
    }

    /// Upgrades socket buffer sizes after an ephemeral punch socket wins promotion to active QUIC.
    fn promote_buffers(&self) {}
}

/// Production UDP transport backed by a real `tokio::net::UdpSocket` + `quinn::udp::UdpSocketState`
/// with enlarged 4 MiB kernel buffers, UDP GSO/GRO offload, and real kernel write backpressure.
pub struct RealUdpTransport {
    socket: UdpSocket,
    udp_state: UdpSocketState,
    local: SocketAddr,
    /// Latched true if OS/VPN/TUN adapter rejects UDP GSO (`UDP_SEND_MSG_SIZE` / `UDP_SEGMENT`).
    gso_disabled: AtomicBool,
    /// Latched true if OS/VPN/TUN adapter rejects `WSASendMsg` / `sendmsg` control messages (e.g. `IP_ECN`).
    sendmsg_disabled: AtomicBool,
}

impl RealUdpTransport {
    pub async fn bind(addr: SocketAddr) -> io::Result<Arc<Self>> {
        Self::bind_with_buf_size(addr, UDP_SOCKET_BUF_BYTES).await
    }

    pub async fn bind_with_buf_size(addr: SocketAddr, buf_bytes: usize) -> io::Result<Arc<Self>> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            let _ = sock.set_only_v6(true);
        }
        disable_udp_connreset(&sock);
        // Best-effort enlarge kernel send/recv buffers (capped by OS sysctl limits on Linux/macOS).
        let _ = sock.set_recv_buffer_size(buf_bytes);
        let _ = sock.set_send_buffer_size(buf_bytes);
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;

        let std_sock: std::net::UdpSocket = sock.into();
        let udp_state = UdpSocketState::new((&std_sock).into())?;
        let socket = UdpSocket::from_std(std_sock)?;
        let local = socket.local_addr()?;
        Ok(Arc::new(Self {
            socket,
            udp_state,
            local,
            gso_disabled: AtomicBool::new(false),
            sendmsg_disabled: AtomicBool::new(false),
        }))
    }

    pub fn from_socket(socket: UdpSocket) -> io::Result<Arc<Self>> {
        let udp_state = UdpSocketState::new((&socket).into())?;
        let local = socket.local_addr()?;
        Ok(Arc::new(Self {
            socket,
            udp_state,
            local,
            gso_disabled: AtomicBool::new(false),
            sendmsg_disabled: AtomicBool::new(false),
        }))
    }

    fn send_chunks_plain(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for (idx, seg) in transmit.contents.chunks(seg_size).enumerate() {
            match self.socket.try_send_to(seg, transmit.destination) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // Only report WouldBlock if ZERO segments were transmitted; otherwise
                    // returning WouldBlock causes Quinn to re-transmit already-sent segments 0..idx!
                    return if idx == 0 { Err(e) } else { Ok(()) };
                }
                Err(e) if is_msg_too_big(&e) => continue,
                Err(e) => {
                    if idx == 0 {
                        return Err(e);
                    }
                    continue;
                }
            }
        }
        Ok(())
    }
}

impl UdpTransport for RealUdpTransport {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: SocketAddr) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.socket.send_to(buf, target).await })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move { self.socket.recv_from(buf).await })
    }

    fn try_send_to(&self, buf: &[u8], target: SocketAddr) -> Option<io::Result<usize>> {
        Some(self.socket.try_send_to(buf, target))
    }

    fn try_recv_from(&self, buf: &mut [u8]) -> Option<io::Result<(usize, SocketAddr)>> {
        Some(self.socket.try_recv_from(buf))
    }

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Option<Poll<io::Result<(usize, SocketAddr)>>> {
        let mut read_buf = ReadBuf::new(buf);
        match self.socket.poll_recv_from(cx, &mut read_buf) {
            Poll::Ready(Ok(addr)) => Some(Poll::Ready(Ok((read_buf.filled().len(), addr)))),
            Poll::Ready(Err(e)) => Some(Poll::Ready(Err(e))),
            Poll::Pending => Some(Poll::Pending),
        }
    }

    fn supports_direct_poll(&self) -> bool {
        true
    }

    fn poll_recv_direct(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.socket.poll_recv_ready(cx))?;
            match self.socket.try_io(Interest::READABLE, || {
                self.udp_state.recv((&self.socket).into(), bufs, meta)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    continue;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn try_send_transmit(&self, transmit: &Transmit<'_>) -> Option<io::Result<()>> {
        if self.sendmsg_disabled.load(Ordering::Relaxed) {
            return Some(self.send_chunks_plain(transmit));
        }
        if transmit.segment_size.is_some() && self.gso_disabled.load(Ordering::Relaxed) {
            return Some(self.send_chunks_plain(transmit));
        }

        let res = self.socket.try_io(Interest::WRITABLE, || {
            self.udp_state.try_send((&self.socket).into(), transmit)
        });
        match res {
            Ok(()) => Some(Ok(())),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Some(Err(e)),
            Err(e) if is_msg_too_big(&e) => {
                // Normal during QUIC PMTUD upper-bound probing; let QUIC step MTU down cleanly.
                Some(Ok(()))
            }
            Err(_) => {
                // On Windows VPN/TUN/Wintun/Clash drivers, WSASendMsg with UDP_SEND_MSG_SIZE or
                // IP_ECN control messages can fail with WSAEINVAL/WSAEOPNOTSUPP/WSAENOPROTOOPT
                // (often mapped to ErrorKind::Other). Immediately fall back to plain send_to and,
                // if plain send_to succeeds, latch gso_disabled / sendmsg_disabled so zero packets drop!
                match self.send_chunks_plain(transmit) {
                    Ok(()) => {
                        if transmit.segment_size.is_some() {
                            self.gso_disabled.store(true, Ordering::Relaxed);
                        } else {
                            self.sendmsg_disabled.store(true, Ordering::Relaxed);
                        }
                        Some(Ok(()))
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => Some(Err(e)),
                    Err(_) => Some(Ok(())),
                }
            }
        }
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }

    fn max_transmit_segments(&self) -> usize {
        if self.gso_disabled.load(Ordering::Relaxed)
            || self.sendmsg_disabled.load(Ordering::Relaxed)
        {
            1
        } else {
            self.udp_state
                .max_gso_segments()
                .min(MAX_GSO_BURST_SEGMENTS)
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.udp_state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.udp_state.may_fragment()
    }

    fn spawn_ephemeral(&self) -> BoxFuture<'_, io::Result<Option<Arc<dyn UdpTransport>>>> {
        Box::pin(async move {
            if !self.local.is_ipv4() {
                return Ok(None);
            }
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            let sock = Self::bind_with_buf_size(bind_addr, EPHEMERAL_UDP_BUF_BYTES).await?;
            Ok(Some(sock as Arc<dyn UdpTransport>))
        })
    }

    fn promote_buffers(&self) {
        let sock_ref = SockRef::from(&self.socket);
        let _ = sock_ref.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
        let _ = sock_ref.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    }
}
