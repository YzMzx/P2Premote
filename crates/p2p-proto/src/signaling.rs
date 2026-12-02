use crate::crypto::{CertFingerprint, SessionId};
use crate::priority::{Candidate, NatMappingKind};
use crate::relay::RelayRole;
use crate::{ProtoError, MAX_SIGNAL_FRAME};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayGrant {
    pub relay_udp_addr: Option<SocketAddr>,
    pub relay_tcp_addr: Option<SocketAddr>,
    pub relay_tls_cert_fp: Option<CertFingerprint>,
    pub expires_unix_sec: u64,
    pub role: RelayRole,
    pub auth_tag_hex: String,
}

impl RelayGrant {
    pub fn auth_tag(&self) -> Result<[u8; 16], ProtoError> {
        let raw = hex::decode(&self.auth_tag_hex)
            .map_err(|_| ProtoError::InvalidField("relay_auth_tag_hex"))?;
        raw.try_into()
            .map_err(|_| ProtoError::InvalidField("relay_auth_tag_len"))
    }
}

/// Coordinated advanced P3 hole-punch round mode carried by `SignalMessage::PunchSync`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PunchSyncMode {
    /// Birthday Paradox multi-socket NAT punch (Cone <-> Symmetric-Random):
    /// the Symmetric side opens `sym_sockets` ephemeral UDP sockets sending to `cone_addr`,
    /// while the Cone side sprays `cone_probes` unique random ports on `sym_ip`.
    Birthday {
        cone_addr: SocketAddr,
        sym_ip: IpAddr,
        port_min: u16,
        port_max: u16,
        sym_sockets: u16,
        cone_probes: u16,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalMessage {
    Register {
        peer_id: String,
        cert_fp: CertFingerprint,
    },
    Registered {
        peer_id: String,
        observed_ip: IpAddr,
        /// Server-advertised IPv4 UDP address-probe endpoints (primary + secondary for dual-port NAT profiling).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        probe_v4_addrs: Vec<SocketAddr>,
        /// Server-advertised IPv6 UDP address-probe endpoints.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        probe_v6_addrs: Vec<SocketAddr>,
    },
    Heartbeat,
    HeartbeatAck,
    ConnectRequest {
        target_peer_id: String,
        candidates: Vec<Candidate>,
        #[serde(default)]
        nat_hint: NatMappingKind,
    },
    IncomingSession {
        session_id: SessionId,
        from_peer_id: String,
        peer_cert_fp: CertFingerprint,
        session_key_hex: String,
        peer_candidates: Vec<Candidate>,
        relay_grant: RelayGrant,
        #[serde(default)]
        peer_nat_hint: NatMappingKind,
        /// Delay (ms) the Responder waits after sending SessionAccept so both peers start punching simultaneously.
        #[serde(default)]
        responder_punch_delay_ms: u32,
    },
    SessionAccept {
        session_id: SessionId,
        candidates: Vec<Candidate>,
        #[serde(default)]
        nat_hint: NatMappingKind,
    },
    SessionReject {
        session_id: SessionId,
        reason: String,
    },
    SessionReady {
        session_id: SessionId,
        peer_id: String,
        peer_cert_fp: CertFingerprint,
        session_key_hex: String,
        peer_candidates: Vec<Candidate>,
        relay_grant: RelayGrant,
        punch_start_delay_ms: u32,
        #[serde(default)]
        peer_nat_hint: NatMappingKind,
    },
    CandidateTrickle {
        session_id: SessionId,
        candidate: Candidate,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_hint: Option<NatMappingKind>,
    },
    /// Synchronized advanced punch trigger (e.g. Birthday Paradox multi-socket round),
    /// relayed by the signaling server to the active session peer.
    PunchSync {
        session_id: SessionId,
        round: u32,
        mode: PunchSyncMode,
        #[serde(default)]
        delay_ms: u32,
    },
    Error {
        code: String,
        message: String,
    },
}

pub async fn write_signal_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &SignalMessage,
) -> Result<(), ProtoError> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_SIGNAL_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: bytes.len(),
            max: MAX_SIGNAL_FRAME,
        });
    }
    let len = bytes.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_signal_msg<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<SignalMessage, ProtoError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_SIGNAL_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: len,
            max: MAX_SIGNAL_FRAME,
        });
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let msg = serde_json::from_slice(&buf)?;
    Ok(msg)
}
