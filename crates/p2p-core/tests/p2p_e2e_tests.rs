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
        "expected predictive multi-port P3 NAT punch through sequential symmetric NAT, got {:?}",
        sess_a.all_paths()
    );
    verify_quic_stream_and_datagram(&sess_a, &sess_b, "p3-predictive-punch").await;
}
