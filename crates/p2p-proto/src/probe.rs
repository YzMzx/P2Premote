use crate::{ProtoError, MAGIC_ADDR_PROBE, PROTO_VERSION};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const PROBE_KIND_REQUEST: u8 = 0x01;
pub const PROBE_KIND_RESPONSE: u8 = 0x02;

pub const PROBE_HEADER_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressProbePacket {
    Request { tx_id: u64 },
    Response { tx_id: u64, observed: SocketAddr },
}

impl AddressProbePacket {
    pub fn encode(&self) -> Vec<u8> {
        match *self {
            Self::Request { tx_id } => {
                let mut buf = Vec::with_capacity(PROBE_HEADER_LEN);
                buf.push(MAGIC_ADDR_PROBE);
                buf.push(PROTO_VERSION);
                buf.push(PROBE_KIND_REQUEST);
                buf.push(0);
                buf.extend_from_slice(&tx_id.to_be_bytes());
                buf
            }
            Self::Response { tx_id, observed } => {
                let mut buf = Vec::with_capacity(PROBE_HEADER_LEN + 19);
                buf.push(MAGIC_ADDR_PROBE);
                buf.push(PROTO_VERSION);
                buf.push(PROBE_KIND_RESPONSE);
                buf.push(0);
                buf.extend_from_slice(&tx_id.to_be_bytes());
                match observed.ip() {
                    IpAddr::V4(v4) => {
                        buf.push(4);
                        buf.extend_from_slice(&observed.port().to_be_bytes());
                        buf.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        buf.push(6);
                        buf.extend_from_slice(&observed.port().to_be_bytes());
                        buf.extend_from_slice(&v6.octets());
                    }
                }
                buf
            }
        }
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.len() < PROBE_HEADER_LEN {
            return Err(ProtoError::TooShort {
                expected: PROBE_HEADER_LEN,
                actual: buf.len(),
            });
        }
        if buf[0] != MAGIC_ADDR_PROBE {
            return Err(ProtoError::BadMagic(buf[0]));
        }
        if buf[1] != PROTO_VERSION {
            return Err(ProtoError::UnsupportedVersion(buf[1]));
        }
        let tx_id = u64::from_be_bytes(buf[4..12].try_into().unwrap());
        match buf[2] {
            PROBE_KIND_REQUEST => Ok(Self::Request { tx_id }),
            PROBE_KIND_RESPONSE => {
                if buf.len() < PROBE_HEADER_LEN + 3 {
                    return Err(ProtoError::TooShort {
                        expected: PROBE_HEADER_LEN + 3,
                        actual: buf.len(),
                    });
                }
                let family = buf[12];
                let port = u16::from_be_bytes([buf[13], buf[14]]);
                let ip = match family {
                    4 => {
                        if buf.len() < PROBE_HEADER_LEN + 7 {
                            return Err(ProtoError::TooShort {
                                expected: PROBE_HEADER_LEN + 7,
                                actual: buf.len(),
                            });
                        }
                        IpAddr::V4(Ipv4Addr::new(buf[15], buf[16], buf[17], buf[18]))
                    }
                    6 => {
                        if buf.len() < PROBE_HEADER_LEN + 19 {
                            return Err(ProtoError::TooShort {
                                expected: PROBE_HEADER_LEN + 19,
                                actual: buf.len(),
                            });
                        }
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&buf[15..31]);
                        IpAddr::V6(Ipv6Addr::from(octets))
                    }
                    _ => return Err(ProtoError::InvalidField("addr_family")),
                };
                Ok(Self::Response {
                    tx_id,
                    observed: SocketAddr::new(ip, port),
                })
            }
            kind => Err(ProtoError::InvalidKind(kind)),
        }
    }
}
