use crate::{MAGIC_ADDR_PROBE, MAGIC_PATH_CTRL, MAGIC_UDP_RELAY};

/// Demultiplexed packet classification based on the first byte of a UDP datagram.
///
/// Per RFC 9000 (with Grease QUIC Bit disabled), all QUIC packets have bit 6 set
/// (short header: 0x40..=0x7F, long header: 0x80..=0xFF), so 0x10..=0x1F never collides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemuxKind {
    AddressProbe,
    PathControl,
    UdpRelay,
    Quic,
    Unknown(u8),
}

#[inline]
pub fn classify_packet(buf: &[u8]) -> DemuxKind {
    let Some(&first) = buf.first() else {
        return DemuxKind::Unknown(0);
    };
    match first {
        MAGIC_ADDR_PROBE => DemuxKind::AddressProbe,
        MAGIC_PATH_CTRL => DemuxKind::PathControl,
        MAGIC_UDP_RELAY => DemuxKind::UdpRelay,
        b if b >= 0x40 => DemuxKind::Quic,
        b => DemuxKind::Unknown(b),
    }
}
