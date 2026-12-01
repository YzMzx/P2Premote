use p2p_proto::priority::{classify_local_ip, Candidate, PathPriority};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

/// Gather local host candidates (P0 LAN, P1 Public IPv6, P2 Public IPv4)
/// from system network interfaces.
pub fn gather_local_candidates(v4_port: Option<u16>, v6_port: Option<u16>) -> Vec<Candidate> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            let ip = iface.ip();
            let Some(prio) = classify_local_ip(ip) else {
                continue;
            };
            let port = match ip {
                IpAddr::V4(_) => v4_port,
                IpAddr::V6(_) => v6_port,
            };
            let Some(port) = port else {
                continue;
            };
            let addr = SocketAddr::new(ip, port);
            if seen.insert(addr) {
                out.push(Candidate::with_label(addr, prio, iface.name));
            }
        }
    }

    out.sort_by_key(|c| c.priority);
    out
}

/// Classify a server-observed reflexive address into P1 (Public IPv6), P2 (Public IPv4 direct),
/// or P3 (UDP NAT Punch) by comparing with local interface addresses.
pub fn classify_reflexive_candidate(
    observed: SocketAddr,
    local_candidates: &[Candidate],
) -> Candidate {
    if local_candidates.iter().any(|c| c.addr == observed) {
        // Exact match with a local interface means no NAT port/IP translation occurred.
        let prio = match observed.ip() {
            IpAddr::V6(_) => PathPriority::PublicIpv6Direct,
            IpAddr::V4(v4) => {
                if p2p_proto::priority::is_lan_v4(v4) || v4.is_loopback() {
                    PathPriority::LanDirect
                } else {
                    PathPriority::PublicIpv4Direct
                }
            }
        };
        return Candidate::with_label(observed, prio, "direct-observed");
    }

    let prio = match observed.ip() {
        IpAddr::V6(_) => PathPriority::PublicIpv6Direct,
        IpAddr::V4(_) => PathPriority::UdpNatPunch,
    };
    Candidate::with_label(observed, prio, "reflexive")
}
