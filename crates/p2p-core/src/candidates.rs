use p2p_proto::priority::{classify_local_ip, Candidate, PathPriority};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

/// Returns true if an OS network adapter name looks like a host-local virtual/container/proxy
/// adapter whose private IPv4 address is unreachable across NATs and would only waste NAT
/// port allocations when probed remotely.
pub fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "docker",
        "br-",
        "veth",
        "virbr",
        "vmnet",
        "vboxnet",
        "lo",
    ];
    const SUBSTRINGS: &[&str] = &[
        "vethernet",
        "wsl",
        "hyper-v",
        "virtualbox",
        "vmware",
        "clash",
        "mihomo",
        "sing-box",
        "metacube",
        "npcap",
        "teredo",
        "isatap",
        "loopback",
        "pseudo",
    ];
    if PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    SUBSTRINGS.iter().any(|s| lower.contains(s))
}

/// Gather local host candidates (P0 LAN, P1 Public IPv6, P2 Public IPv4)
/// from system network interfaces, skipping host-local virtual/container adapters.
pub fn gather_local_candidates(v4_port: Option<u16>, v6_port: Option<u16>) -> Vec<Candidate> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if is_virtual_interface_name(&iface.name) {
                continue;
            }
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

/// Returns `Some(true)` if both sides have known public/reflexive IPv4 candidates sharing the same IP,
/// `Some(false)` if both sides have known public/reflexive IPv4 candidates on DIFFERENT IPs,
/// or `None` if either side lacks a public/reflexive IPv4 candidate.
pub fn peers_share_public_ipv4(
    local_candidates: &[Candidate],
    peer_candidates: &[Candidate],
) -> Option<bool> {
    let local_pub: Vec<IpAddr> = local_candidates
        .iter()
        .filter(|c| {
            matches!(
                c.priority,
                PathPriority::UdpNatPunch | PathPriority::PublicIpv4Direct
            ) && c.addr.is_ipv4()
        })
        .map(|c| c.addr.ip())
        .collect();
    let peer_pub: Vec<IpAddr> = peer_candidates
        .iter()
        .filter(|c| {
            matches!(
                c.priority,
                PathPriority::UdpNatPunch | PathPriority::PublicIpv4Direct
            ) && c.addr.is_ipv4()
        })
        .map(|c| c.addr.ip())
        .collect();
    if local_pub.is_empty() || peer_pub.is_empty() {
        return None;
    }
    Some(local_pub.iter().any(|ip| peer_pub.contains(ip)))
}

#[cfg(test)]
mod tests {
    use super::is_virtual_interface_name;

    #[test]
    fn virtual_interface_filter_skips_host_local_adapters_and_keeps_physical() {
        assert!(is_virtual_interface_name("vEthernet (WSL (Hyper-V firewall))"));
        assert!(is_virtual_interface_name("docker0"));
        assert!(is_virtual_interface_name("br-9f3a12bc"));
        assert!(is_virtual_interface_name("VMware Network Adapter VMnet8"));
        assert!(is_virtual_interface_name("Clash Meta"));
        assert!(!is_virtual_interface_name("Ethernet"));
        assert!(!is_virtual_interface_name("Wi-Fi"));
        assert!(!is_virtual_interface_name("en0"));
        assert!(!is_virtual_interface_name("eth0"));
    }
}
