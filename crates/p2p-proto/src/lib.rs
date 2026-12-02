pub mod app;
pub mod crypto;
pub mod demux;
pub mod priority;
pub mod probe;
pub mod punch;
pub mod relay;
pub mod signaling;
pub mod tls;

use thiserror::Error;

pub const PROTO_VERSION: u8 = 1;

pub const MAGIC_ADDR_PROBE: u8 = 0x10;
pub const MAGIC_PATH_CTRL: u8 = 0x11;
pub const MAGIC_UDP_RELAY: u8 = 0x12;

/// Maximum payload carried inside a single UDP relay datagram (safe against fragmentation).
pub const MAX_DATAGRAM_PAYLOAD: usize = 1400;

/// Maximum single frame size over TCP/TLS relay tunnel.
pub const MAX_TCP_RELAY_FRAME: usize = 2048;

/// Maximum single signaling JSON frame size.
pub const MAX_SIGNAL_FRAME: usize = 65_536;

/// Recommended initial/minimum QUIC MTU across all 6 tiers (RFC 9000 minimum, IPv6 + 48B relay safe).
pub const SAFE_QUIC_MTU: u16 = 1200;

/// Safe PMTUD upper bound across all 6 tiers including P4 UDP Relay (48B header) + VPN/TUN/PPPoE:
/// 1320 + 48 (RelayHeader) + 28 (IPv4+UDP) = 1396 <= 1400B VPN/TUN MTU.
pub const SAFE_QUIC_MAX_MTU: u16 = 1320;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("packet too short: expected at least {expected} bytes, got {actual}")]
    TooShort { expected: usize, actual: usize },

    #[error("unexpected magic byte: 0x{0:02x}")]
    BadMagic(u8),

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("invalid packet kind: 0x{0:02x}")]
    InvalidKind(u8),

    #[error("invalid field value: {0}")]
    InvalidField(&'static str),

    #[error("HMAC authentication failed")]
    AuthFailed,

    #[error("payload exceeds maximum size ({actual} > {max})")]
    PayloadTooLarge { actual: usize, max: usize },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
