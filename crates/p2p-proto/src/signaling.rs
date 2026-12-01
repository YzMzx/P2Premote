use crate::crypto::{CertFingerprint, SessionId};
use crate::priority::Candidate;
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
    },
    Heartbeat,
    HeartbeatAck,
    ConnectRequest {
        target_peer_id: String,
        candidates: Vec<Candidate>,
    },
    IncomingSession {
        session_id: SessionId,
        from_peer_id: String,
        peer_cert_fp: CertFingerprint,
        session_key_hex: String,
        peer_candidates: Vec<Candidate>,
        relay_grant: RelayGrant,
    },
    SessionAccept {
        session_id: SessionId,
        candidates: Vec<Candidate>,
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
    },
    CandidateTrickle {
        session_id: SessionId,
        candidate: Candidate,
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
