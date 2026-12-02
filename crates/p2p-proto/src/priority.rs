use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Connection path priority tiers (P0 = highest priority, P5 = lowest fallback).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PathPriority {
    /// P0: Local Area Network direct UDP.
    LanDirect = 0,
    /// P1: Public IPv6 direct UDP.
    PublicIpv6Direct = 1,
    /// P2: Public IPv4 direct UDP.
    PublicIpv4Direct = 2,
    /// P3: UDP NAT Hole Punching direct.
    UdpNatPunch = 3,
    /// P4: Self-developed UDP Relay.
    UdpRelay = 4,
    /// P5: Self-developed TCP/TLS Relay.
    TcpTlsRelay = 5,
}

impl PathPriority {
    /// Numeric priority tier (0..=5). Smaller means higher priority.
    pub const fn tier(self) -> u8 {
        self as u8
    }

    /// Returns true if `self` has strictly higher priority than `other`.
    pub const fn is_higher_than(self, other: Self) -> bool {
        (self as u8) < (other as u8)
    }

    /// Returns true if this tier is a direct peer-to-peer path (P0..=P3).
    pub const fn is_direct(self) -> bool {
        (self as u8) <= (Self::UdpNatPunch as u8)
    }

    /// Returns true if this tier uses a relay server (P4 or P5).
    pub const fn is_relay(self) -> bool {
        !self.is_direct()
    }

    pub const fn short_code(self) -> &'static str {
        match self {
            Self::LanDirect => "P0-LAN",
            Self::PublicIpv6Direct => "P1-IPv6",
            Self::PublicIpv4Direct => "P2-IPv4",
            Self::UdpNatPunch => "P3-NAT-Punch",
            Self::UdpRelay => "P4-UDP-Relay",
            Self::TcpTlsRelay => "P5-TCP-TLS-Relay",
        }
    }
}

impl TryFrom<u8> for PathPriority {
    type Error = crate::ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::LanDirect),
            1 => Ok(Self::PublicIpv6Direct),
            2 => Ok(Self::PublicIpv4Direct),
            3 => Ok(Self::UdpNatPunch),
            4 => Ok(Self::UdpRelay),
            5 => Ok(Self::TcpTlsRelay),
            _ => Err(crate::ProtoError::InvalidField("priority")),
        }
    }
}

impl fmt::Display for PathPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_code())
    }
}

impl Ord for PathPriority {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.tier().cmp(&other.tier())
    }
}

impl PartialOrd for PathPriority {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Detected IPv4 NAT external-port mapping behavior (RFC 4787 / dual-port probe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NatMappingKind {
    /// Not yet probed or only a single probe endpoint responded.
    #[default]
    Unknown,
    /// Endpoint-Independent Mapping (Cone NAT or direct public host):
    /// external IP:port stays identical across different remote endpoints.
    EndpointIndependent,
    /// Endpoint-Dependent Mapping (Symmetric NAT) with predictable linear port stride.
    SymmetricSequential {
        /// Observed signed port delta per new destination (typically +1..+16).
        stride: i16,
        /// Most recently observed external port at the time of probing.
        last_port: u16,
    },
    /// Endpoint-Dependent Mapping (Symmetric NAT) with random/unpredictable port allocation.
    SymmetricRandom {
        /// Inferred ephemeral port allocation lower bound.
        range_min: u16,
        /// Inferred ephemeral port allocation upper bound.
        range_max: u16,
    },
}

impl NatMappingKind {
    pub const fn is_cone(self) -> bool {
        matches!(self, Self::EndpointIndependent)
    }

    pub const fn is_symmetric(self) -> bool {
        matches!(
            self,
            Self::SymmetricSequential { .. } | Self::SymmetricRandom { .. }
        )
    }

    /// Infer NAT mapping behavior from sequential probes to two distinct remote UDP endpoints
    /// (`first` probed before `second` from the exact same local UDP socket).
    pub fn infer_from_dual_probe(first: SocketAddr, second: SocketAddr) -> Self {
        if first == second {
            return Self::EndpointIndependent;
        }
        if first.ip() == second.ip() {
            let delta = second.port() as i32 - first.port() as i32;
            // Allow up to ±48 delta so busy CGNATs with background port allocation drift
            // between probe 1 and probe 2 are still classified as sequential rather than random.
            if delta != 0 && delta.abs() <= 48 {
                return Self::SymmetricSequential {
                    stride: delta as i16,
                    last_port: second.port(),
                };
            }
            let lo = first.port().min(second.port());
            let hi = first.port().max(second.port());
            let (range_min, range_max) = if lo >= 49152 && hi > 60999 {
                (49152, 65535)
            } else if lo >= 32768 && hi <= 60999 {
                (32768, 60999)
            } else if lo >= 32768 {
                (32768, 65535)
            } else if lo >= 10000 {
                (10000, 65535)
            } else {
                (1024, 65535)
            };
            return Self::SymmetricRandom {
                range_min,
                range_max,
            };
        }
        Self::SymmetricRandom {
            range_min: 1024,
            range_max: 65535,
        }
    }
}

/// A reachable network candidate exchanged during signaling.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Candidate {
    pub addr: SocketAddr,
    pub priority: PathPriority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl Candidate {
    pub fn new(addr: SocketAddr, priority: PathPriority) -> Self {
        Self {
            addr,
            priority,
            label: None,
        }
    }

    pub fn with_label(addr: SocketAddr, priority: PathPriority, label: impl Into<String>) -> Self {
        Self {
            addr,
            priority,
            label: Some(label.into()),
        }
    }
}

/// Classify a local interface IP into P0 (LAN), P1 (Public IPv6), or P2 (Public IPv4).
/// Returns `None` for loopback, multicast, unspecified, or link-local IPv6 (without scope).
pub fn classify_local_ip(ip: IpAddr) -> Option<PathPriority> {
    match ip {
        IpAddr::V4(v4) => classify_local_v4(v4),
        IpAddr::V6(v6) => classify_local_v6(v6),
    }
}

pub fn is_lan_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // RFC 1918 private networks
    if v4.is_private() {
        return true;
    }
    // RFC 3927 link-local 169.254.0.0/16
    if v4.is_link_local() {
        return true;
    }
    // RFC 6598 CGNAT 100.64.0.0/10
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return true;
    }
    false
}

fn classify_local_v4(v4: Ipv4Addr) -> Option<PathPriority> {
    if v4.is_loopback()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_documentation()
    {
        return None;
    }
    let o = v4.octets();
    // Exclude RFC 2544 benchmark / common proxy TUN fake-IP range (198.18.0.0/15) & reserved (240.0.0.0/4)
    if (o[0] == 198 && (o[1] == 18 || o[1] == 19)) || o[0] >= 240 || o[0] == 0 {
        return None;
    }
    if is_lan_v4(v4) {
        Some(PathPriority::LanDirect)
    } else {
        Some(PathPriority::PublicIpv4Direct)
    }
}

fn classify_local_v6(v6: Ipv6Addr) -> Option<PathPriority> {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return None;
    }
    let segs = v6.segments();
    let seg0 = segs[0];
    // Link-local fe80::/10 requires scope id; skip for cross-host signaling.
    if (seg0 & 0xffc0) == 0xfe80 {
        return None;
    }
    // Skip Teredo (2001:0000::/32) and RFC 3849 documentation (2001:0db8::/32) addresses.
    if seg0 == 0x2001 && (segs[1] == 0x0000 || segs[1] == 0x0db8) {
        return None;
    }
    // Unique Local Address (ULA) fc00::/7 -> LAN
    if (seg0 & 0xfe00) == 0xfc00 {
        return Some(PathPriority::LanDirect);
    }
    // Global unicast (typically 2000::/3) -> Public IPv6
    if (seg0 & 0xe000) == 0x2000 {
        return Some(PathPriority::PublicIpv6Direct);
    }
    None
}
