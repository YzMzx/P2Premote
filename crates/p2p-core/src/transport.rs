use socket2::{Domain, Protocol, Socket, Type};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use tokio::net::UdpSocket;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Target OS UDP socket buffer size (4 MiB) to absorb high-FPS video bursts without kernel drops
/// (Windows defaults to only 64 KiB, which overflows on a single large video frame).
const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Abstraction over a UDP datagram socket so production uses real OS UDP sockets
/// while automated tests can inject stateful NAT / firewall / packet-loss routers.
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
}

/// Production UDP transport backed by a real `tokio::net::UdpSocket` with enlarged kernel buffers.
pub struct RealUdpTransport {
    socket: UdpSocket,
    local: SocketAddr,
}

impl RealUdpTransport {
    pub async fn bind(addr: SocketAddr) -> io::Result<Arc<Self>> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            let _ = sock.set_only_v6(true);
        }
        // Best-effort enlarge kernel send/recv buffers (capped by OS sysctl limits on Linux/macOS).
        let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
        let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;

        let std_sock: std::net::UdpSocket = sock.into();
        let socket = UdpSocket::from_std(std_sock)?;
        let local = socket.local_addr()?;
        Ok(Arc::new(Self { socket, local }))
    }

    pub fn from_socket(socket: UdpSocket) -> io::Result<Arc<Self>> {
        let local = socket.local_addr()?;
        Ok(Arc::new(Self { socket, local }))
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
}
