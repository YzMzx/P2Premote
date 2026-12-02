use crate::crypto::SessionId;
use crate::{
    ProtoError, MAGIC_UDP_RELAY, MAX_DATAGRAM_PAYLOAD, MAX_TCP_RELAY_FRAME, PROTO_VERSION,
};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const RELAY_HEADER_LEN: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RelayRole {
    Initiator = 0,
    Responder = 1,
}

impl RelayRole {
    pub const fn peer_role(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
}

impl TryFrom<u8> for RelayRole {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Initiator),
            1 => Ok(Self::Responder),
            _ => Err(ProtoError::InvalidField("relay_role")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RelayKind {
    Bind = 0x01,
    BindAck = 0x02,
    Data = 0x03,
}

impl TryFrom<u8> for RelayKind {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Bind),
            0x02 => Ok(Self::BindAck),
            0x03 => Ok(Self::Data),
            other => Err(ProtoError::InvalidKind(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayHeader {
    pub kind: RelayKind,
    pub flags: u8,
    pub session_id: SessionId,
    pub role: RelayRole,
    pub auth_tag: [u8; 16],
    pub expires_unix_sec: u64,
}

impl RelayHeader {
    pub fn encode(&self) -> [u8; RELAY_HEADER_LEN] {
        let mut out = [0u8; RELAY_HEADER_LEN];
        out[0] = MAGIC_UDP_RELAY;
        out[1] = PROTO_VERSION;
        out[2] = self.kind as u8;
        out[3] = self.flags;
        out[4..20].copy_from_slice(&self.session_id.0);
        out[20] = self.role as u8;
        // 21..24 reserved padding = 0
        out[24..40].copy_from_slice(&self.auth_tag);
        out[40..48].copy_from_slice(&self.expires_unix_sec.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.len() < RELAY_HEADER_LEN {
            return Err(ProtoError::TooShort {
                expected: RELAY_HEADER_LEN,
                actual: buf.len(),
            });
        }
        if buf[0] != MAGIC_UDP_RELAY {
            return Err(ProtoError::BadMagic(buf[0]));
        }
        if buf[1] != PROTO_VERSION {
            return Err(ProtoError::UnsupportedVersion(buf[1]));
        }
        let kind = RelayKind::try_from(buf[2])?;
        let flags = buf[3];
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&buf[4..20]);
        let role = RelayRole::try_from(buf[20])?;
        let mut auth_tag = [0u8; 16];
        auth_tag.copy_from_slice(&buf[24..40]);
        let expires_unix_sec = u64::from_be_bytes(buf[40..48].try_into().unwrap());
        Ok(Self {
            kind,
            flags,
            session_id: SessionId(sid),
            role,
            auth_tag,
            expires_unix_sec,
        })
    }
}

/// Zero-allocation encoder that writes the 48-byte `RelayHeader` followed by `payload`
/// directly into caller-provided storage (e.g. a stack buffer `[u8; RELAY_HEADER_LEN + MAX_DATAGRAM_PAYLOAD]`).
pub fn encode_udp_relay_into(
    header: &RelayHeader,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, ProtoError> {
    if payload.len() > MAX_DATAGRAM_PAYLOAD {
        return Err(ProtoError::PayloadTooLarge {
            actual: payload.len(),
            max: MAX_DATAGRAM_PAYLOAD,
        });
    }
    let total = RELAY_HEADER_LEN + payload.len();
    if out.len() < total {
        return Err(ProtoError::TooShort {
            expected: total,
            actual: out.len(),
        });
    }
    out[..RELAY_HEADER_LEN].copy_from_slice(&header.encode());
    out[RELAY_HEADER_LEN..total].copy_from_slice(payload);
    Ok(total)
}

pub fn encode_udp_relay_packet(
    header: &RelayHeader,
    payload: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if payload.len() > MAX_DATAGRAM_PAYLOAD {
        return Err(ProtoError::PayloadTooLarge {
            actual: payload.len(),
            max: MAX_DATAGRAM_PAYLOAD,
        });
    }
    let total = RELAY_HEADER_LEN + payload.len();
    let mut out = vec![0u8; total];
    encode_udp_relay_into(header, payload, &mut out)?;
    Ok(out)
}

pub fn decode_udp_relay_packet(buf: &[u8]) -> Result<(RelayHeader, &[u8]), ProtoError> {
    let header = RelayHeader::decode(buf)?;
    let payload = &buf[RELAY_HEADER_LEN..];
    if payload.len() > MAX_DATAGRAM_PAYLOAD {
        return Err(ProtoError::PayloadTooLarge {
            actual: payload.len(),
            max: MAX_DATAGRAM_PAYLOAD,
        });
    }
    Ok((header, payload))
}

/// Encode an observed reflexive SocketAddr as an optional payload in `RelayKind::BindAck`.
/// Format matches `AddressProbePacket::Response` body: `[family:1][port:2][ip:4|16]`.
pub fn encode_observed_addr(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&addr.port().to_be_bytes());
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&addr.port().to_be_bytes());
            out.extend_from_slice(&v6.octets());
        }
    }
    out
}

/// Decode an optional observed reflexive SocketAddr carried inside `RelayKind::BindAck`.
/// Returns `None` for legacy empty BindAck payloads or malformed bytes.
pub fn decode_observed_addr(buf: &[u8]) -> Option<SocketAddr> {
    if buf.len() < 3 {
        return None;
    }
    let port = u16::from_be_bytes([buf[1], buf[2]]);
    match buf[0] {
        4 if buf.len() >= 7 => {
            let ip = IpAddr::V4(Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]));
            Some(SocketAddr::new(ip, port))
        }
        6 if buf.len() >= 19 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[3..19]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

/// Append a single length-prefixed TCP/TLS relay frame into a coalescing batch buffer
/// so multiple queued frames can be flushed inside a single TLS 1.3 record.
#[inline]
pub fn append_tcp_relay_frame(buf: &mut Vec<u8>, frame: &[u8]) -> Result<(), ProtoError> {
    if frame.len() > MAX_TCP_RELAY_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: frame.len(),
            max: MAX_TCP_RELAY_FRAME,
        });
    }
    let len = frame.len() as u32;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(frame);
    Ok(())
}

/// Write a length-prefixed frame over a TCP/TLS relay stream in a single contiguous write
/// (avoiding split 4B + payload TLS 1.3 records and double AEAD overhead).
pub async fn write_tcp_relay_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> Result<(), ProtoError> {
    if frame.len() > MAX_TCP_RELAY_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: frame.len(),
            max: MAX_TCP_RELAY_FRAME,
        });
    }
    let len = frame.len() as u32;
    let total = 4 + frame.len();
    if frame.len() <= 2048 {
        let mut stack = [0u8; 4 + 2048];
        stack[..4].copy_from_slice(&len.to_be_bytes());
        stack[4..total].copy_from_slice(frame);
        writer.write_all(&stack[..total]).await?;
    } else {
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(frame);
        writer.write_all(&buf).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Read a length-prefixed frame from a TCP/TLS relay stream.
pub async fn read_tcp_relay_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, ProtoError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_TCP_RELAY_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: len,
            max: MAX_TCP_RELAY_FRAME,
        });
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}
