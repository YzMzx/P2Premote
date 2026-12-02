pub mod probe_svc;
pub mod relay_tcp;
pub mod relay_udp;
pub mod signaling_svc;

use anyhow::Result;
use p2p_proto::crypto::CertFingerprint;
use p2p_proto::tls::{build_tls13_server_config, SelfSignedIdentity};
use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

pub const SERVER_CTRL_ALPN: &[u8] = b"p2premote-ctrl/1";
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::info;

/// On Windows, disable SIO_UDP_CONNRESET on unconnected UDP sockets so ICMP Port Unreachable
/// replies from disconnected peers never poison recv_from/send_to with WSAECONNRESET (10054).
#[cfg(windows)]
fn disable_udp_connreset(sock: &socket2::Socket) {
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
fn disable_udp_connreset(_sock: &socket2::Socket) {}

/// Binds a non-blocking UDP socket with best-effort enlarged send/recv buffers
/// and Windows SIO_UDP_CONNRESET disabled.
fn bind_udp_socket(addr: SocketAddr, buf_bytes: usize) -> Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    disable_udp_connreset(&sock);
    let _ = sock.set_recv_buffer_size(buf_bytes);
    let _ = sock.set_send_buffer_size(buf_bytes);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub signal_bind: SocketAddr,
    pub probe_bind: SocketAddr,
    pub probe_v6_bind: Option<SocketAddr>,
    pub relay_udp_bind: SocketAddr,
    pub relay_tcp_bind: SocketAddr,
    /// Optional advertised IP address in RelayGrant (useful behind cloud NAT / EIP).
    pub public_ip: Option<IpAddr>,
    /// Shared secret for HMAC-signed relay route tokens.
    pub relay_secret: [u8; 32],
    /// Validity period for issued relay tokens.
    pub relay_token_ttl_secs: u64,
    /// Coordinated delay before simultaneous hole-punch burst.
    pub punch_start_delay_ms: u32,
    /// Optional directory to persist the server's Ed25519 TLS 1.3 cert & key across restarts.
    pub cert_dir: Option<PathBuf>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        Self {
            signal_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            probe_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            probe_v6_bind: None,
            relay_udp_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            relay_tcp_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            public_ip: None,
            relay_secret: secret,
            relay_token_ttl_secs: 3600,
            punch_start_delay_ms: 40,
            cert_dir: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct ServerStats {
    pub addr_probes_answered: AtomicU64,
    pub udp_relay_binds: AtomicU64,
    pub udp_relay_packets_forwarded: AtomicU64,
    pub udp_relay_bytes_forwarded: AtomicU64,
    pub tcp_relay_binds: AtomicU64,
    pub tcp_relay_packets_forwarded: AtomicU64,
    pub tcp_relay_bytes_forwarded: AtomicU64,
}

impl ServerStats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            addr_probes_answered: self.addr_probes_answered.load(Ordering::Relaxed),
            udp_relay_binds: self.udp_relay_binds.load(Ordering::Relaxed),
            udp_relay_packets_forwarded: self.udp_relay_packets_forwarded.load(Ordering::Relaxed),
            udp_relay_bytes_forwarded: self.udp_relay_bytes_forwarded.load(Ordering::Relaxed),
            tcp_relay_binds: self.tcp_relay_binds.load(Ordering::Relaxed),
            tcp_relay_packets_forwarded: self.tcp_relay_packets_forwarded.load(Ordering::Relaxed),
            tcp_relay_bytes_forwarded: self.tcp_relay_bytes_forwarded.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StatsSnapshot {
    pub addr_probes_answered: u64,
    pub udp_relay_binds: u64,
    pub udp_relay_packets_forwarded: u64,
    pub udp_relay_bytes_forwarded: u64,
    pub tcp_relay_binds: u64,
    pub tcp_relay_packets_forwarded: u64,
    pub tcp_relay_bytes_forwarded: u64,
}

pub struct P2pServerHandle {
    pub signal_addr: SocketAddr,
    pub probe_addr: SocketAddr,
    pub probe_v6_addr: Option<SocketAddr>,
    pub relay_udp_addr: SocketAddr,
    pub relay_tcp_addr: SocketAddr,
    pub tls_cert_fp: CertFingerprint,
    pub stats: Arc<ServerStats>,
    shutdown_tx: watch::Sender<bool>,
}

impl P2pServerHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for P2pServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub async fn start_server(cfg: ServerConfig) -> Result<P2pServerHandle> {
    let identity = match &cfg.cert_dir {
        Some(dir) => SelfSignedIdentity::load_or_generate(
            &dir.join("server.cert.der"),
            &dir.join("server.key.der"),
            "p2p-server",
        )?,
        None => SelfSignedIdentity::generate("p2p-server")?,
    };
    let tls_cert_fp = identity.fingerprint;

    let tls_cfg =
        build_tls13_server_config(&identity, None, vec![SERVER_CTRL_ALPN.to_vec()])?;
    let tls_acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let signal_listener = TcpListener::bind(cfg.signal_bind).await?;
    let signal_addr = signal_listener.local_addr()?;

    let probe_socket = Arc::new(bind_udp_socket(cfg.probe_bind, 512 * 1024)?);
    let probe_addr = probe_socket.local_addr()?;

    let probe_v6 = match cfg.probe_v6_bind {
        Some(addr) => match bind_udp_socket(addr, 512 * 1024) {
            Ok(sock) => {
                let sock = Arc::new(sock);
                let local = sock.local_addr()?;
                Some((sock, local))
            }
            Err(err) => {
                tracing::warn!(%addr, %err, "IPv6 address-probe bind unavailable; continuing with IPv4");
                None
            }
        },
        None => None,
    };
    let probe_v6_addr = probe_v6.as_ref().map(|(_, a)| *a);

    let relay_udp_socket = Arc::new(bind_udp_socket(cfg.relay_udp_bind, 4 * 1024 * 1024)?);
    let relay_udp_addr = relay_udp_socket.local_addr()?;

    let relay_tcp_listener = TcpListener::bind(cfg.relay_tcp_bind).await?;
    let relay_tcp_addr = relay_tcp_listener.local_addr()?;

    let advertised_probe_v4 = SocketAddr::new(
        cfg.public_ip.unwrap_or_else(|| resolve_advertise_ip(probe_addr.ip())),
        probe_addr.port(),
    );
    let advertised_udp = SocketAddr::new(
        cfg.public_ip.unwrap_or_else(|| resolve_advertise_ip(relay_udp_addr.ip())),
        relay_udp_addr.port(),
    );
    let advertised_tcp = SocketAddr::new(
        cfg.public_ip.unwrap_or_else(|| resolve_advertise_ip(relay_tcp_addr.ip())),
        relay_tcp_addr.port(),
    );
    let mut advertised_probe_v4_addrs = vec![advertised_probe_v4];
    if advertised_udp != advertised_probe_v4 {
        advertised_probe_v4_addrs.push(advertised_udp);
    }
    let advertised_probe_v6_addrs: Vec<SocketAddr> = probe_v6_addr
        .map(|a| vec![SocketAddr::new(resolve_advertise_ip(a.ip()), a.port())])
        .unwrap_or_default();

    let stats = Arc::new(ServerStats::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 1. Address Probe Service (IPv4)
    tokio::spawn(probe_svc::run_probe_service(
        probe_socket,
        Arc::clone(&stats),
        shutdown_rx.clone(),
    ));

    // 1b. Optional Address Probe Service (IPv6)
    if let Some((sock_v6, _)) = probe_v6 {
        tokio::spawn(probe_svc::run_probe_service(
            sock_v6,
            Arc::clone(&stats),
            shutdown_rx.clone(),
        ));
    }

    // 2. UDP Relay Service (P4)
    tokio::spawn(relay_udp::run_udp_relay(
        relay_udp_socket,
        cfg.relay_secret,
        Arc::clone(&stats),
        shutdown_rx.clone(),
    ));

    // 3. TCP/TLS Relay Service (P5)
    tokio::spawn(relay_tcp::run_tcp_relay(
        relay_tcp_listener,
        tls_acceptor.clone(),
        cfg.relay_secret,
        Arc::clone(&stats),
        shutdown_rx.clone(),
    ));

    // 4. Signaling Service (TCP/TLS)
    let sig_ctx = signaling_svc::SignalingContext {
        relay_secret: cfg.relay_secret,
        relay_token_ttl_secs: cfg.relay_token_ttl_secs,
        advertised_udp: Some(advertised_udp),
        advertised_tcp: Some(advertised_tcp),
        advertised_probe_v4_addrs,
        advertised_probe_v6_addrs,
        tls_cert_fp,
        punch_start_delay_ms: cfg.punch_start_delay_ms,
    };
    tokio::spawn(signaling_svc::run_signaling_server(
        signal_listener,
        tls_acceptor,
        sig_ctx,
        shutdown_rx,
    ));

    info!(
        %signal_addr,
        %probe_addr,
        %relay_udp_addr,
        %relay_tcp_addr,
        %tls_cert_fp,
        "p2p-server started"
    );

    Ok(P2pServerHandle {
        signal_addr,
        probe_addr,
        probe_v6_addr,
        relay_udp_addr,
        relay_tcp_addr,
        tls_cert_fp,
        stats,
        shutdown_tx,
    })
}

fn resolve_advertise_ip(ip: IpAddr) -> IpAddr {
    if ip.is_unspecified() {
        match ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        }
    } else {
        ip
    }
}
