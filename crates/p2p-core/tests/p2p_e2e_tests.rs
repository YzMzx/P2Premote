use bytes::Bytes;
use p2p_core::sim::{fake_lan_addr, new_fault_controls, NatProfile, SimNatTransport};
use p2p_core::{NodeConfig, P2pNode, P2pSession, RealUdpTransport, UdpTransport};
use p2p_proto::priority::{Candidate, PathPriority};
use p2p_server::{start_server, ServerConfig};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

async fn verify_quic_stream_and_datagram(
    init: &P2pSession,
    resp: &P2pSession,
    tag: &str,
) {
    // 1. Reliable bidirectional QUIC stream
    let accept_fut = async {
        let (mut s, mut r) = resp.accept_bi().await.expect("resp accept_bi");
        let data = r.read_to_end(4096).await.expect("resp read_to_end");
        s.write_all(&data).await.expect("resp write_all");
        s.finish().expect("resp finish");
    };
    let open_fut = async {
        let (mut s, mut r) = init.open_bi().await.expect("init open_bi");
        let payload = format!("stream-payload-{tag}");
        s.write_all(payload.as_bytes()).await.expect("init write_all");
        s.finish().expect("init finish");
        let echoed = r.read_to_end(4096).await.expect("init read_to_end");
        assert_eq!(echoed, payload.as_bytes());
    };
    tokio::join!(accept_fut, open_fut);

    // 2. Unreliable RFC 9221 QUIC Datagram
    let dg_payload = format!("dgram-payload-{tag}");
    let mut matched = false;
    for _ in 0..3 {
        init.send_datagram(Bytes::from(dg_payload.clone()))
            .expect("init send_datagram");
        if let Ok(Ok(rx)) = tokio::time::timeout(Duration::from_secs(2), resp.read_datagram()).await
        {
            if rx.as_ref() == dg_payload.as_bytes() {
                resp.send_datagram(rx).expect("resp echo datagram");
                if let Ok(Ok(back)) =
                    tokio::time::timeout(Duration::from_secs(2), init.read_datagram()).await
                {
                    if back.as_ref() == dg_payload.as_bytes() {
                        matched = true;
                        break;
                    }
                }
            }
        }
    }
    assert!(matched, "QUIC datagram roundtrip failed for {tag}");
}

async fn wait_for_priority(
    session: &P2pSession,
    expected: PathPriority,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Some(p) = session.active_path() {
            if p.priority == expected {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// P0: LAN direct beats P4/P5 relays; zero relay data packets forwarded.
#[tokio::test]
async fn test_p0_lan_direct_quic() {
    let srv = start_server(ServerConfig::default()).await.unwrap();

    let sock_a = RealUdpTransport::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let sock_b = RealUdpTransport::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let mut cfg_a = NodeConfig::new("peer-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(sock_a);
    cfg_a.extra_candidates = vec![Candidate::new(addr_a, PathPriority::LanDirect)];

    let mut cfg_b = NodeConfig::new("peer-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(sock_b);
    cfg_b.extra_candidates = vec![Candidate::new(addr_b, PathPriority::LanDirect)];

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("peer-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::LanDirect, Duration::from_secs(2)).await,
        "expected P0 LAN direct, got {:?}",
        sess_a.active_path()
    );

    let before = srv.stats.snapshot();
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p0-lan").await;
    let after = srv.stats.snapshot();

    assert!(
        after.udp_relay_bytes_forwarded - before.udp_relay_bytes_forwarded < 512,
        "P0 LAN traffic must not traverse UDP relay"
    );
    assert!(
        after.tcp_relay_bytes_forwarded - before.tcp_relay_bytes_forwarded < 512,
        "P0 LAN traffic must not traverse TCP relay"
    );
}

/// P1: Public IPv6 direct path (using real IPv6 socket [::1]) beats P4/P5 relays.
#[tokio::test]
async fn test_p1_public_ipv6_direct_quic() {
    let Ok(sock_a_v6) =
        RealUdpTransport::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await
    else {
        return;
    };
    let sock_b_v6 =
        RealUdpTransport::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0))
            .await
            .unwrap();
    let v6_a = sock_a_v6.local_addr().unwrap();
    let v6_b = sock_b_v6.local_addr().unwrap();

    let srv = start_server(ServerConfig::default()).await.unwrap();

    let mut cfg_a = NodeConfig::new("v6-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.gather_system_interfaces = false;
    cfg_a.custom_v6_transport = Some(sock_a_v6);
    cfg_a.extra_candidates = vec![Candidate::new(v6_a, PathPriority::PublicIpv6Direct)];

    let mut cfg_b = NodeConfig::new("v6-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.gather_system_interfaces = false;
    cfg_b.custom_v6_transport = Some(sock_b_v6);
    cfg_b.extra_candidates = vec![Candidate::new(v6_b, PathPriority::PublicIpv6Direct)];

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("v6-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::PublicIpv6Direct, Duration::from_secs(2)).await,
        "expected P1 Public IPv6 direct, got {:?}",
        sess_a.active_path()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p1-ipv6").await;
}

/// P2: Public IPv4 direct path beats P3/P4/P5.
#[tokio::test]
async fn test_p2_public_ipv4_direct_quic() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::PublicDirect,
        fake_lan_addr(11, 50001),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PublicDirect,
        fake_lan_addr(12, 50002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("pub4-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(Arc::clone(&nat_a) as _);
    cfg_a.extra_candidates = vec![Candidate::new(nat_a.wan_addr(), PathPriority::PublicIpv4Direct)];

    let mut cfg_b = NodeConfig::new("pub4-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(Arc::clone(&nat_b) as _);
    cfg_b.extra_candidates = vec![Candidate::new(nat_b.wan_addr(), PathPriority::PublicIpv4Direct)];

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("pub4-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::PublicIpv4Direct, Duration::from_secs(2)).await,
        "expected P2 Public IPv4 direct, got {:?}",
        sess_a.active_path()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p2-ipv4").await;
}

/// P3: Real UDP NAT hole punching across Port-Restricted Cone <-> Port-Restricted Cone NAT!
#[tokio::test]
async fn test_p3_udp_nat_hole_punching_port_restricted_cone() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(21, 51001),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(22, 51002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("cone-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("cone-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("cone-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(3)).await,
        "expected P3 UDP NAT hole punch on Initiator, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(3)).await,
        "expected P3 UDP NAT hole punch on Responder, got {:?}",
        sess_b.all_paths()
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = srv.stats.snapshot();
    let accept_task = async {
        let (mut s, mut r) = sess_b.accept_bi().await.unwrap();
        let data = r.read_to_end(128 * 1024).await.unwrap();
        assert_eq!(data.len(), 64 * 1024);
        s.write_all(b"ACK-64K").await.unwrap();
        s.finish().unwrap();
    };
    let send_task = async {
        let (mut s, mut r) = sess_a.open_bi().await.unwrap();
        let big = vec![0xABu8; 64 * 1024];
        s.write_all(&big).await.unwrap();
        s.finish().unwrap();
        let ack = r.read_to_end(1024).await.unwrap();
        assert_eq!(ack, b"ACK-64K");
    };
    tokio::join!(accept_task, send_task);
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-nat-punch").await;
    let after = srv.stats.snapshot();

    let relay_delta = after.udp_relay_bytes_forwarded - before.udp_relay_bytes_forwarded;
    assert!(
        relay_delta < 2048,
        "64 KiB QUIC traffic should go direct over P3 NAT punch, but {relay_delta} bytes hit UDP relay!"
    );
}

/// P4: Symmetric NAT <-> Symmetric NAT causes direct punch to fail; seamlessly falls back to P4 UDP Relay.
#[tokio::test]
async fn test_p4_udp_relay_fallback_under_symmetric_nat() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::Symmetric,
        fake_lan_addr(31, 52001),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::Symmetric,
        fake_lan_addr(32, 52002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("sym-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("sym-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("sym-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpRelay, Duration::from_secs(3)).await,
        "expected P4 UDP Relay fallback under Symmetric NAT, got {:?}",
        sess_a.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p4-udp-relay").await;

    let stats = srv.stats.snapshot();
    assert!(
        stats.udp_relay_packets_forwarded > 0,
        "expected UDP relay packets > 0"
    );
}

/// P5: Enterprise UDP-Blocked firewall forces seamless fallback to P5 TCP/TLS Relay!
#[tokio::test]
async fn test_p5_tcp_tls_relay_fallback_when_udp_blocked() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::UdpBlocked,
        fake_lan_addr(41, 53001),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(42, 53002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("tcp-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("tcp-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("tcp-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::TcpTlsRelay, Duration::from_secs(3)).await,
        "expected P5 TCP/TLS Relay when UDP is blocked, got {:?}",
        sess_a.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p5-tcp-tls-relay").await;

    let stats = srv.stats.snapshot();
    assert!(
        stats.tcp_relay_packets_forwarded > 0,
        "expected TCP/TLS relay packets > 0"
    );
}

/// Seamless live hot-upgrade (P4 -> P3) AND live hot-failover (P3 -> P4) on the SAME QUIC connection!
#[tokio::test]
async fn test_live_hot_upgrade_p4_to_p3_and_failover_back_to_p4() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let ctrl_a = new_fault_controls();
    ctrl_a.block_direct_peers.store(true, Ordering::Relaxed);

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(51, 54001),
        server_addrs.clone(),
        Arc::clone(&ctrl_a),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(52, 54002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("mig-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.direct_grace_period = Duration::from_millis(80);
    cfg_a.path_timeout = Duration::from_millis(900);
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("mig-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.path_timeout = Duration::from_millis(900);
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("mig-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpRelay, Duration::from_secs(2)).await,
        "Phase 1: expected P4 UDP Relay, got {:?}",
        sess_a.active_path()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "phase1-p4").await;

    // Phase 2: Lift direct peer block -> live hot-upgrade P4 -> P3
    ctrl_a.block_direct_peers.store(false, Ordering::Relaxed);
    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "Phase 2: expected live hot-upgrade to P3 NAT Punch, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "Phase 2: expected responder hot-upgrade to P3 NAT Punch, got {:?}",
        sess_b.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "phase2-p3-upgraded").await;

    // Phase 3: Sever direct P3 link mid-connection -> live hot-failover P3 -> P4 without breaking QUIC!
    ctrl_a.block_direct_peers.store(true, Ordering::Relaxed);
    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpRelay, Duration::from_secs(4)).await,
        "Phase 3: expected live failover back to P4 UDP Relay, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpRelay, Duration::from_secs(4)).await,
        "Phase 3: expected responder failover back to P4 UDP Relay, got {:?}",
        sess_b.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "phase3-p4-failover").await;
}

/// Multi-tier race: P0 LAN + P2 Public IPv4 + P4 UDP Relay + P5 TCP/TLS Relay all reachable simultaneously;
/// verifies strict priority precedence elects P0 LAN Direct.
#[tokio::test]
async fn test_parallel_race_elects_strict_highest_priority_p0() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::PublicDirect,
        fake_lan_addr(61, 55001),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PublicDirect,
        fake_lan_addr(62, 55002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    // Advertise BOTH P0 and P2 (plus P3 reflexive via probe + P4/P5 relays via server)
    let mut cfg_a = NodeConfig::new("race-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(Arc::clone(&nat_a) as _);
    cfg_a.extra_candidates = vec![
        Candidate::new(nat_a.wan_addr(), PathPriority::PublicIpv4Direct),
        Candidate::new(nat_a.wan_addr(), PathPriority::LanDirect),
    ];

    let mut cfg_b = NodeConfig::new("race-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(Arc::clone(&nat_b) as _);
    cfg_b.extra_candidates = vec![
        Candidate::new(nat_b.wan_addr(), PathPriority::PublicIpv4Direct),
        Candidate::new(nat_b.wan_addr(), PathPriority::LanDirect),
    ];

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("race-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::LanDirect, Duration::from_secs(2)).await,
        "expected strict priority winner P0 LAN, got {:?}",
        sess_a.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "race-p0").await;
}

/// P3 Predictive Multi-Port Punch: PortRestrictedCone <-> Sequential-Port Symmetric NAT (+2 stride)
/// breaks through to direct P3-NAT-Punch without falling back permanently to P4 UDP Relay!
#[tokio::test]
async fn test_p3_predictive_multiport_punch_through_sequential_symmetric_nat() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(61, 55001),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::SymmetricSequential { stride: 2 },
        fake_lan_addr(62, 55002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("pred-cone-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("pred-sym-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("pred-sym-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "expected predictive multi-port P3 NAT punch on Initiator, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "expected predictive multi-port P3 NAT punch on Responder, got {:?}",
        sess_b.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-predictive-punch").await;
}

/// P3: Address-Restricted Cone <-> Symmetric (Random ports) punches through immediately via
/// peer-reflexive discovery + ICE Triggered Check so BOTH sides upgrade to P3.
#[tokio::test]
async fn test_p3_address_restricted_cone_to_symmetric_random() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::AddressRestrictedCone,
        fake_lan_addr(71, 56001),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::Symmetric,
        fake_lan_addr(72, 56002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("arc-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("arc-sym-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("arc-sym-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(3)).await,
        "expected P3 on AddressRestrictedCone peer, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(3)).await,
        "expected P3 on Symmetric peer, got {:?}",
        sess_b.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-arc-sym").await;
}

/// P3 Cross-Slope Punch: SymmetricSequential(stride=1) <-> SymmetricSequential(stride=1)
/// WITH asymmetric background CGNAT port drift (+7 on A, +12 on B, odd combined parity!).
/// Slope +1 (Initiator ascending) vs Slope -1 (Responder descending) + Pass 2 parity flip
/// guarantees collision where legacy ±16 alternating spray had 0% probability.
#[tokio::test]
async fn test_p3_sym_seq_to_sym_seq_cross_slope_with_cgnat_drift() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let ctrl_a = new_fault_controls();
    ctrl_a.sym_initial_drift_steps.store(7, Ordering::Relaxed);
    let ctrl_b = new_fault_controls();
    ctrl_b.sym_initial_drift_steps.store(12, Ordering::Relaxed);

    let nat_a = SimNatTransport::new(
        NatProfile::SymmetricSequential { stride: 1 },
        fake_lan_addr(81, 57001),
        server_addrs.clone(),
        ctrl_a,
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::SymmetricSequential { stride: 1 },
        fake_lan_addr(82, 57002),
        server_addrs,
        ctrl_b,
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("symseq1-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("symseq1-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("symseq1-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "expected P3 cross-slope punch on Initiator (SymSeq+drift), got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "expected P3 cross-slope punch on Responder (SymSeq+drift), got {:?}",
        sess_b.all_paths()
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = srv.stats.snapshot();
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-symseq-cross-drift").await;
    let after = srv.stats.snapshot();
    let relay_delta = after.udp_relay_bytes_forwarded - before.udp_relay_bytes_forwarded;
    assert!(
        relay_delta < 2048,
        "traffic should bypass UDP relay after SymSeq<->SymSeq cross-slope P3 punch, got {relay_delta} relayed bytes"
    );
}

/// P3 Cross-Slope Punch: SymmetricSequential(stride=2) <-> SymmetricSequential(stride=2)
/// with background drift (+3 and +5 stride steps).
#[tokio::test]
async fn test_p3_sym_seq_stride2_to_sym_seq_stride2() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let ctrl_a = new_fault_controls();
    ctrl_a.sym_initial_drift_steps.store(3, Ordering::Relaxed);
    let ctrl_b = new_fault_controls();
    ctrl_b.sym_initial_drift_steps.store(5, Ordering::Relaxed);

    let nat_a = SimNatTransport::new(
        NatProfile::SymmetricSequential { stride: 2 },
        fake_lan_addr(83, 57003),
        server_addrs.clone(),
        ctrl_a,
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::SymmetricSequential { stride: 2 },
        fake_lan_addr(84, 57004),
        server_addrs,
        ctrl_b,
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("symseq2-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("symseq2-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("symseq2-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "expected P3 cross-slope punch (stride=2) on Initiator, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "expected P3 cross-slope punch (stride=2) on Responder, got {:?}",
        sess_b.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-symseq2-cross").await;
}

/// P3 Birthday Paradox Multi-Socket Punch: PortRestrictedCone <-> Symmetric (random ports).
/// Coordinates 256 ephemeral sockets on the Symmetric side + 384..512 random probes on the Cone side,
/// promotes the winning ephemeral socket inside MuxSocket, and hot-upgrades P4 -> P3 on BOTH sides!
#[tokio::test]
async fn test_p3_birthday_paradox_cone_to_symmetric_random() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(91, 58001),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::Symmetric,
        fake_lan_addr(92, 58002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("bday-cone-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("bday-sym-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("bday-sym-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(6)).await,
        "expected Birthday Paradox P3 punch on Cone peer, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(6)).await,
        "expected Birthday Paradox P3 punch on Symmetric peer, got {:?}",
        sess_b.all_paths()
    );

    tokio::time::sleep(Duration::from_millis(120)).await;
    let before = srv.stats.snapshot();
    let accept_task = async {
        let (mut s, mut r) = sess_b.accept_bi().await.unwrap();
        let data = r.read_to_end(128 * 1024).await.unwrap();
        assert_eq!(data.len(), 64 * 1024);
        s.write_all(b"BDAY-ACK-64K").await.unwrap();
        s.finish().unwrap();
    };
    let send_task = async {
        let (mut s, mut r) = sess_a.open_bi().await.unwrap();
        let big = vec![0xCDu8; 64 * 1024];
        s.write_all(&big).await.unwrap();
        s.finish().unwrap();
        let ack = r.read_to_end(1024).await.unwrap();
        assert_eq!(ack, b"BDAY-ACK-64K");
    };
    tokio::join!(accept_task, send_task);
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-birthday-paradox").await;
    let after = srv.stats.snapshot();

    let relay_delta = after.udp_relay_bytes_forwarded - before.udp_relay_bytes_forwarded;
    assert!(
        relay_delta < 2048,
        "64 KiB traffic after Birthday Paradox P3 upgrade should bypass relay, got {relay_delta} bytes"
    );
}

/// P3 over high-latency (120ms RTT) + 5% loss WAN between two Port-Restricted Cone NATs.
#[tokio::test]
async fn test_p3_high_latency_lossy_wan_synchronized_punch() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let ctrl_a = new_fault_controls();
    ctrl_a.direct_delay_ms.store(60, Ordering::Relaxed);
    ctrl_a.direct_loss_pct.store(5, Ordering::Relaxed);
    let ctrl_b = new_fault_controls();
    ctrl_b.direct_delay_ms.store(60, Ordering::Relaxed);
    ctrl_b.direct_loss_pct.store(5, Ordering::Relaxed);

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(93, 58003),
        server_addrs.clone(),
        ctrl_a,
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(94, 58004),
        server_addrs,
        ctrl_b,
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("wan-cone-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("wan-cone-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("wan-cone-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(5)).await,
        "expected P3 over 120ms lossy WAN on Initiator, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(5)).await,
        "expected P3 over 120ms lossy WAN on Responder, got {:?}",
        sess_b.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-wan-lossy").await;
}

/// P3 Recovery via Relay BindAck + CandidateTrickle: even when `probe_v4_addr` is completely
/// disabled/blocked, both peers learn their live reflexive address from P4 `RelayKind::BindAck`,
/// trickle it via signaling, and seamlessly hot-upgrade P4 -> P3!
#[tokio::test]
async fn test_p3_relay_bind_ack_trickle_when_probe_disabled() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(95, 58005),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(96, 58006),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("trickle-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = None; // Probe intentionally disabled!
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("trickle-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = None; // Probe intentionally disabled!
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("trickle-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "expected P4 -> P3 hot-upgrade via BindAck + CandidateTrickle on Initiator, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(4)).await,
        "expected P4 -> P3 hot-upgrade via BindAck + CandidateTrickle on Responder, got {:?}",
        sess_b.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-bindack-trickle").await;
}

/// P3 Birthday Paradox (reverse role): Symmetric-Random Initiator <-> PortRestrictedCone Responder.
/// Verifies Responder-triggered PunchSync::Birthday + Initiator ephemeral socket promotion.
#[tokio::test]
async fn test_p3_birthday_paradox_symmetric_initiator_to_cone_responder() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::Symmetric,
        fake_lan_addr(97, 58007),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(98, 58008),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("bday-sym-init", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("bday-cone-resp", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("bday-cone-resp"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(6)).await,
        "expected Birthday Paradox P3 on Symmetric Initiator, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(6)).await,
        "expected Birthday Paradox P3 on Cone Responder, got {:?}",
        sess_b.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-birthday-reverse").await;
}

/// Verifies:
/// 1. When P0 LAN direct succeeds immediately, delayed P5 TCP/TLS relay is NEVER opened (0 server binds).
/// 2. Production RealUdpTransport (OS socket with UdpSocketState GSO/GRO + direct poll_recv) transfers
///    512 KiB stream bulk data + datagrams cleanly with zero background recv pump tasks.
#[tokio::test]
async fn test_real_os_direct_poll_gso_throughput_and_zero_wasted_p5() {
    let srv = start_server(ServerConfig::default()).await.unwrap();

    let sock_a = RealUdpTransport::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let sock_b = RealUdpTransport::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let mut cfg_a = NodeConfig::new("gso-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(sock_a);
    cfg_a.extra_candidates = vec![Candidate::new(addr_a, PathPriority::LanDirect)];

    let mut cfg_b = NodeConfig::new("gso-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(sock_b);
    cfg_b.extra_candidates = vec![Candidate::new(addr_b, PathPriority::LanDirect)];

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    assert!(node_a.max_transmit_segments() >= 1);

    let (sess_a, sess_b) = tokio::join!(node_a.connect("gso-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::LanDirect, Duration::from_secs(2)).await,
        "expected P0 LAN direct, got {:?}",
        sess_a.active_path()
    );

    // Wait past default p5_launch_delay (400ms) and verify ZERO P5 TCP/TLS connections were wasted!
    tokio::time::sleep(Duration::from_millis(550)).await;
    let stats = srv.stats.snapshot();
    assert_eq!(
        stats.tcp_relay_binds, 0,
        "delayed on-demand P5 must NOT open any TCP/TLS tunnel when P0 LAN is healthy"
    );

    // Transfer 512 KiB over real OS UDP socket (exercises GSO bursts + direct zero-copy poll_recv)
    let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let recv_task = tokio::spawn(async move {
        let (mut send, mut recv) = sess_b.accept_bi().await.unwrap();
        let got = recv.read_to_end(1024 * 1024).await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
        send.write_all(b"ok").await.unwrap();
        send.finish().unwrap();
        sess_b
    });
    let (mut send, mut recv) = sess_a.open_bi().await.unwrap();
    send.write_all(&payload).await.unwrap();
    send.finish().unwrap();
    let ack = recv.read_to_end(16).await.unwrap();
    assert_eq!(ack, b"ok");
    let _sess_b = recv_task.await.unwrap();
}

/// Verifies Quinn perceives Direct <-> Relay transitions:
/// - Responder's Quinn connection natively migrates to a new virtual IP (resetting BBR, RTT & PMTUD).
/// - Initiator's migration_epoch advances (resetting PathAwareBbrController).
/// - Both upgrade (P4 -> P3) and failover (P3 -> P4) keep the exact same QUIC connection alive!
#[tokio::test]
async fn test_quinn_perceives_cross_tier_migration_both_directions() {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let ctrl_a = new_fault_controls();
    ctrl_a.block_direct_peers.store(true, Ordering::Relaxed);

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(61, 56001),
        server_addrs.clone(),
        Arc::clone(&ctrl_a),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(62, 56002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("qmig-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.direct_grace_period = Duration::from_millis(80);
    cfg_a.path_timeout = Duration::from_millis(800);
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("qmig-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.path_timeout = Duration::from_millis(800);
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("qmig-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(wait_for_priority(&sess_a, PathPriority::UdpRelay, Duration::from_secs(2)).await);
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "qmig-p4-initial").await;
    let vaddr_phase1 = sess_b.remote_virtual_addr();
    assert_eq!(sess_a.migration_epoch(), 0);
    assert_eq!(sess_b.migration_epoch(), 0);

    // Phase 2: Lift direct block -> P4 -> P3 upgrade triggers Quinn migration!
    ctrl_a.block_direct_peers.store(false, Ordering::Relaxed);
    assert!(wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(3)).await);
    assert!(wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(3)).await);
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "qmig-p3-upgraded").await;

    assert!(sess_a.migration_epoch() >= 1, "Initiator must bump migration_epoch on P4->P3");
    assert!(sess_b.migration_epoch() >= 1, "Responder must bump migration_epoch on P4->P3");
    let vaddr_phase2 = sess_b.remote_virtual_addr();
    assert_eq!(vaddr_phase2.port(), vaddr_phase1.port());
    assert_ne!(
        vaddr_phase2.ip(),
        vaddr_phase1.ip(),
        "Quinn Server must natively migrate to a distinct virtual IP on Relay -> Direct"
    );

    // Phase 3: Block direct again -> P3 -> P4 failover triggers second Quinn migration!
    ctrl_a.block_direct_peers.store(true, Ordering::Relaxed);
    assert!(wait_for_priority(&sess_a, PathPriority::UdpRelay, Duration::from_secs(3)).await);
    assert!(wait_for_priority(&sess_b, PathPriority::UdpRelay, Duration::from_secs(3)).await);
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "qmig-p4-failover").await;

    assert!(sess_a.migration_epoch() >= 2, "Initiator must bump migration_epoch on P3->P4");
    assert!(sess_b.migration_epoch() >= 2, "Responder must bump migration_epoch on P3->P4");
    let vaddr_phase3 = sess_b.remote_virtual_addr();
    assert_eq!(vaddr_phase3.port(), vaddr_phase1.port());
    assert_ne!(
        vaddr_phase3.ip(),
        vaddr_phase2.ip(),
        "Quinn Server must natively migrate to a fresh virtual IP on Direct -> Relay"
    );
}

/// Verifies on-demand P5 TCP/TLS tunnel launches when UDP is blocked, upgrades live to direct
/// once UDP is restored, and closes/reclaims the idle P5 tunnel after direct stabilizes.
#[tokio::test]
async fn test_p5_on_demand_launch_and_reclaim_after_direct_stabilizes() {
    use p2p_core::path_manager::{PathRoute, PathState};

    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let ctrl_a = new_fault_controls();
    ctrl_a.block_all_udp.store(true, Ordering::Relaxed);

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(65, 56005),
        server_addrs.clone(),
        Arc::clone(&ctrl_a),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(66, 56006),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("p5rec-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.p5_launch_delay = Duration::from_millis(150);
    cfg_a.p5_reclaim_delay = Duration::from_millis(600);
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("p5rec-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.p5_launch_delay = Duration::from_millis(150);
    cfg_b.p5_reclaim_delay = Duration::from_millis(600);
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("p5rec-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::TcpTlsRelay, Duration::from_secs(3)).await,
        "expected delayed on-demand P5 when UDP is blocked, got {:?}",
        sess_a.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p5-before-reclaim").await;
    assert!(srv.stats.snapshot().tcp_relay_binds >= 2);

    // Restore UDP -> upgrades to P3 Direct via BindAck/trickle + direct probes, then reclaims P5!
    ctrl_a.block_all_udp.store(false, Ordering::Relaxed);
    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(5)).await,
        "expected upgrade to P3 Direct after UDP restored, got {:?}",
        sess_a.all_paths()
    );
    assert!(
        wait_for_priority(&sess_b, PathPriority::UdpNatPunch, Duration::from_secs(5)).await,
        "expected Responder upgrade to P3 Direct, got {:?}",
        sess_b.all_paths()
    );

    // Wait for p5_reclaim_delay (600ms) + prober tick -> P5 path must be closed & marked Dead
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let p5_dead_a = sess_a
            .all_paths()
            .iter()
            .find(|p| p.route == PathRoute::TcpTlsRelay)
            .map(|p| p.state == PathState::Dead)
            .unwrap_or(true);
        let p5_dead_b = sess_b
            .all_paths()
            .iter()
            .find(|p| p.route == PathRoute::TcpTlsRelay)
            .map(|p| p.state == PathState::Dead)
            .unwrap_or(true);
        if p5_dead_a && p5_dead_b {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected idle P5 tunnels to be reclaimed after direct stabilized; A={:?}, B={:?}",
            sess_a.all_paths(),
            sess_b.all_paths()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    verify_quic_stream_and_datagram(&sess_a, &sess_b, "direct-after-p5-reclaim").await;
}

/// Real OS RealUdpTransport bulk transfer over P4 UDP Relay (no direct candidates advertised):
/// exercises GSO segment splitting into stack-buffer P4 TX + in-place memmove P4 RX in poll_recv!
#[tokio::test]
async fn test_real_os_p4_udp_relay_inplace_memmove_and_stack_tx_bulk() {
    let srv = start_server(ServerConfig::default()).await.unwrap();

    let sock_a = RealUdpTransport::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let sock_b = RealUdpTransport::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // Advertise NO direct candidates and NO probe_v4_addr -> forces P4 UDP Relay on real OS sockets!
    let mut cfg_a = NodeConfig::new("real-p4-a", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.direct_grace_period = Duration::from_millis(50);
    cfg_a.custom_v4_transport = Some(sock_a);

    let mut cfg_b = NodeConfig::new("real-p4-b", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(sock_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("real-p4-b"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    assert!(
        wait_for_priority(&sess_a, PathPriority::UdpRelay, Duration::from_secs(2)).await
            || wait_for_priority(&sess_a, PathPriority::UdpNatPunch, Duration::from_secs(2)).await,
        "expected P4 UDP Relay (or BindAck-upgraded P3), got {:?}",
        sess_a.all_paths()
    );

    // Send 128 KiB stream payload exercising multi-segment GSO -> stack P4 encode -> in-place memmove RX
    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 241) as u8).collect();
    let expected = payload.clone();
    let recv_task = tokio::spawn(async move {
        let (mut send, mut recv) = sess_b.accept_bi().await.unwrap();
        let got = recv.read_to_end(256 * 1024).await.unwrap();
        assert_eq!(got, expected);
        send.write_all(b"p4-ok").await.unwrap();
        send.finish().unwrap();
        sess_b
    });
    let (mut send, mut recv) = sess_a.open_bi().await.unwrap();
    send.write_all(&payload).await.unwrap();
    send.finish().unwrap();
    let ack = recv.read_to_end(16).await.unwrap();
    assert_eq!(ack, b"p4-ok");
    let _sess_b = recv_task.await.unwrap();
    assert!(
        srv.stats.snapshot().udp_relay_packets_forwarded > 0,
        "expected real OS P4 UDP relay packets forwarded"
    );
}

/// Regression test for high-RTT WAN/relay links (~400ms E2E RTT):
/// verifies that RTT-adaptive GOP drain threshold never prematurely resets in-flight GOP streams
/// at 150ms, and that video frames stream cleanly across multiple GOP rotations!
#[tokio::test]
async fn test_high_rtt_video_uni_stream_delivers_frames_without_premature_reset() {
    use p2p_core::remote_session::RemoteSession;
    use p2p_proto::app::{PermissionBits, VideoCodec};

    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let ctrl_a = new_fault_controls();
    ctrl_a.direct_delay_ms.store(200, Ordering::Relaxed); // 200ms each way => ~400ms E2E RTT!
    let ctrl_b = new_fault_controls();
    ctrl_b.direct_delay_ms.store(200, Ordering::Relaxed);

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(71, 57001),
        server_addrs.clone(),
        ctrl_a,
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(72, 57002),
        server_addrs,
        ctrl_b,
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("hrtt-client", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("hrtt-host", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("hrtt-host"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());

    let (cli_res, host_res) = tokio::join!(
        RemoteSession::connect_client(sess_a, "viewer", "secret", PermissionBits::ALL),
        RemoteSession::accept_host(sess_b, "secret", PermissionBits::ALL),
    );
    let (_cli, mut cli_ch) = cli_res.unwrap();
    let (host, _host_ch) = host_res.unwrap();

    // Send 2 GOPs (IDR + P-frame each, 24 KB IDRs) over ~400ms RTT link.
    // Previously hardcoded 150ms OLD_GOP_STALL_THRESHOLD would abort GOP #1 before ACK!
    let idr1 = vec![0xAAu8; 24 * 1024];
    let p1 = vec![0xBBu8; 4 * 1024];
    let idr2 = vec![0xCCu8; 24 * 1024];
    host.send_video_frame_stream(1, 1000, VideoCodec::H264, true, idr1)
        .await
        .unwrap();
    host.send_video_frame_stream(2, 34_000, VideoCodec::H264, false, p1)
        .await
        .unwrap();
    // Wait briefly so GOP #1 is in-flight, then rotate to GOP #2
    tokio::time::sleep(Duration::from_millis(80)).await;
    host.send_video_frame_stream(3, 120_000, VideoCodec::H264, true, idr2)
        .await
        .unwrap();

    // Client must receive at least the latest GOP #2 IDR cleanly within 3s (never 0 FPS!).
    let mut got_ids = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, cli_ch.video_rx.recv()).await {
            Ok(Some(f)) => {
                got_ids.push(f.frame_id);
                if f.frame_id == 3 {
                    break;
                }
            }
            _ => break,
        }
    }
    assert!(
        got_ids.contains(&3),
        "high-RTT video uni-stream must deliver IDR frames without premature 150ms reset; got {got_ids:?}"
    );
}

/// Regression test for Host (QUIC Server) anti-amplification deadlock on cross-tier path migration:
/// Simulates a real unidirectional Host -> Client video stream over a 120ms RTT WAN link where
/// the Client sends NO application traffic of its own, while live-switching P4 -> P3 -> P4.
/// Verifies Quinn Server migrates twice cleanly and ALL video frames arrive quickly with ZERO 5s stall.
#[tokio::test]
async fn test_unidirectional_host_video_migration_p4_p3_p4_zero_anti_amplification_stall() {
    use p2p_core::remote_session::RemoteSession;
    use p2p_proto::app::{PermissionBits, VideoCodec};

    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let ctrl_a = new_fault_controls();
    ctrl_a.block_direct_peers.store(true, Ordering::Relaxed);
    ctrl_a.direct_delay_ms.store(60, Ordering::Relaxed); // 60ms each way => ~120ms direct RTT
    let ctrl_b = new_fault_controls();
    ctrl_b.direct_delay_ms.store(60, Ordering::Relaxed);

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(75, 57011),
        server_addrs.clone(),
        Arc::clone(&ctrl_a),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(76, 57012),
        server_addrs,
        ctrl_b,
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("uni-mig-client", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.direct_grace_period = Duration::from_millis(80);
    cfg_a.path_timeout = Duration::from_millis(800);
    cfg_a.custom_v4_transport = Some(nat_a);

    let mut cfg_b = NodeConfig::new("uni-mig-host", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.path_timeout = Duration::from_millis(800);
    cfg_b.custom_v4_transport = Some(nat_b);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("uni-mig-host"), node_b.accept());
    let (sess_a, sess_b) = (sess_a.unwrap(), sess_b.unwrap());
    assert!(wait_for_priority(&sess_a, PathPriority::UdpRelay, Duration::from_secs(2)).await);

    let (cli_res, host_res) = tokio::join!(
        RemoteSession::connect_client(sess_a, "viewer", "secret", PermissionBits::ALL),
        RemoteSession::accept_host(sess_b, "secret", PermissionBits::ALL),
    );
    let (_cli, mut cli_ch) = cli_res.unwrap();
    let (host, _host_ch) = host_res.unwrap();

    // Phase 1 (P4): send initial IDR
    host.send_video_frame_stream(1, 1000, VideoCodec::H264, true, vec![0x11u8; 8 * 1024])
        .await
        .unwrap();
    let f1 = tokio::time::timeout(Duration::from_secs(2), cli_ch.video_rx.recv())
        .await
        .expect("phase 1 frame timeout")
        .unwrap();
    assert_eq!(f1.frame_id, 1);
    let vaddr_p4 = host.session().remote_virtual_addr();

    // Phase 2: lift direct block -> P4 -> P3 live migration while Client sends ZERO app traffic!
    ctrl_a.block_direct_peers.store(false, Ordering::Relaxed);
    assert!(wait_for_priority(host.session(), PathPriority::UdpNatPunch, Duration::from_secs(3)).await);
    // Give the anti-amplification NetProbe kick a moment to trigger & validate Host's new path,
    // then send a large 24 KiB IDR (>> 3x tiny ACK anti-amplification limit!).
    let t_p3 = tokio::time::Instant::now();
    host.send_video_frame_stream(2, 50_000, VideoCodec::H264, true, vec![0x22u8; 24 * 1024])
        .await
        .unwrap();
    let f2 = tokio::time::timeout(Duration::from_millis(1800), cli_ch.video_rx.recv())
        .await
        .expect("phase 2 P3 migrated IDR must arrive fast without 5s anti-amplification deadlock")
        .unwrap();
    assert_eq!(f2.frame_id, 2);
    assert!(t_p3.elapsed() < Duration::from_millis(1800));
    let vaddr_p3 = host.session().remote_virtual_addr();
    assert_ne!(vaddr_p3.ip(), vaddr_p4.ip(), "Host QUIC Server must migrate virtual IP on P4->P3");

    // Phase 3: block direct again -> P3 -> P4 live failover while Client sends ZERO app traffic!
    ctrl_a.block_direct_peers.store(true, Ordering::Relaxed);
    assert!(wait_for_priority(host.session(), PathPriority::UdpRelay, Duration::from_secs(3)).await);
    let t_back = tokio::time::Instant::now();
    host.send_video_frame_stream(3, 100_000, VideoCodec::H264, true, vec![0x33u8; 24 * 1024])
        .await
        .unwrap();
    let f3 = tokio::time::timeout(Duration::from_millis(1800), cli_ch.video_rx.recv())
        .await
        .expect("phase 3 P4 failover IDR must arrive fast without anti-amplification deadlock")
        .unwrap();
    assert_eq!(f3.frame_id, 3);
    assert!(t_back.elapsed() < Duration::from_millis(1800));
    let vaddr_back = host.session().remote_virtual_addr();
    assert_ne!(vaddr_back.ip(), vaddr_p3.ip(), "Host QUIC Server must migrate virtual IP on P3->P4");
}

/// Regression test for automatic Host signaling reconnection after server restart / TCP drop:
/// Verifies a Host P2pNode automatically reconnects and re-registers on the exact same peer_id
/// when p2p-server restarts, allowing a fresh Client to connect without restarting the Host.
#[tokio::test]
async fn test_signaling_auto_reconnect_after_server_restart() {
    let cert_dir = std::env::temp_dir().join(format!("p2p-sig-reconn-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&cert_dir).unwrap();

    let mut srv_cfg = ServerConfig::default();
    srv_cfg.cert_dir = Some(cert_dir.clone());
    let srv1 = start_server(srv_cfg.clone()).await.unwrap();
    let fixed_signal_addr = srv1.signal_addr;
    let fixed_fp = srv1.tls_cert_fp;

    let mut host_cfg = NodeConfig::new("reconn-host", fixed_signal_addr);
    host_cfg.server_cert_fp = Some(fixed_fp);
    host_cfg.gather_system_interfaces = false;
    host_cfg.udp_v6_bind = None;
    let host_node = P2pNode::start(host_cfg).await.unwrap();
    let host_udp = host_node.local_v4_addr();
    let _ = host_udp;

    // Shut down server #1 -> Host's signaling TLS stream closes cleanly.
    srv1.shutdown();
    drop(srv1);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Restart server #2 on the EXACT same signal port & persisted Ed25519 TLS cert!
    srv_cfg.signal_bind = fixed_signal_addr;
    let srv2 = start_server(srv_cfg).await.unwrap();
    assert_eq!(srv2.tls_cert_fp, fixed_fp);

    // Wait up to 3s for Host's signaling supervisor to auto-reconnect and re-register,
    // then connect from a fresh Client and verify full QUIC stream + datagram!
    let mut client_cfg = NodeConfig::new("reconn-client", fixed_signal_addr);
    client_cfg.server_cert_fp = Some(fixed_fp);
    client_cfg.gather_system_interfaces = false;
    client_cfg.udp_v6_bind = None;
    let client_node = P2pNode::start(client_cfg).await.unwrap();

    let mut connected_pair = None;
    for _ in 0..10 {
        let accept_fut = host_node.accept();
        let connect_fut = client_node.connect("reconn-host");
        tokio::select! {
            res = async {
                let (c, h) = tokio::join!(connect_fut, accept_fut);
                (c, h)
            } => {
                if let (Ok(c), Ok(h)) = res {
                    connected_pair = Some((c, h));
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(350)) => {}
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let (sess_c, sess_h) = connected_pair.expect("Host must auto-reconnect to restarted signaling server");
    verify_quic_stream_and_datagram(&sess_c, &sess_h, "after-signaling-reconnect").await;

    let _ = std::fs::remove_dir_all(&cert_dir);
}
