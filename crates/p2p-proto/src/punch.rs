use crate::crypto::{hmac_tag_16, verify_hmac_tag_16, SessionId, SessionKey};
use crate::priority::PathPriority;
use crate::{ProtoError, MAGIC_PATH_CTRL, PROTO_VERSION};

pub const PATH_CTRL_LEN: usize = 56;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PathControlKind {
    PunchPing = 0x01,
    PunchPong = 0x02,
    PathClose = 0x03,
}

impl TryFrom<u8> for PathControlKind {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::PunchPing),
            0x02 => Ok(Self::PunchPong),
            0x03 => Ok(Self::PathClose),
            other => Err(ProtoError::InvalidKind(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathControlPacket {
    pub kind: PathControlKind,
    pub priority: PathPriority,
    pub session_id: SessionId,
    pub path_id: u32,
    pub nonce: u64,
    pub timestamp_ms: u64,
}

impl PathControlPacket {
    pub fn encode_signed(&self, key: &SessionKey) -> [u8; PATH_CTRL_LEN] {
        let mut out = [0u8; PATH_CTRL_LEN];
        out[0] = MAGIC_PATH_CTRL;
        out[1] = PROTO_VERSION;
        out[2] = self.kind as u8;
        out[3] = self.priority.tier();
        out[4..20].copy_from_slice(&self.session_id.0);
        out[20..24].copy_from_slice(&self.path_id.to_be_bytes());
        out[24..32].copy_from_slice(&self.nonce.to_be_bytes());
        out[32..40].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        let tag = hmac_tag_16(key.as_bytes(), &out[0..40]);
        out[40..56].copy_from_slice(&tag);
        out
    }

    /// Reads the SessionId without verifying HMAC so the receiver can look up the SessionKey.
    pub fn peek_session_id(buf: &[u8]) -> Result<SessionId, ProtoError> {
        if buf.len() < PATH_CTRL_LEN {
            return Err(ProtoError::TooShort {
                expected: PATH_CTRL_LEN,
                actual: buf.len(),
            });
        }
        if buf[0] != MAGIC_PATH_CTRL {
            return Err(ProtoError::BadMagic(buf[0]));
        }
        if buf[1] != PROTO_VERSION {
            return Err(ProtoError::UnsupportedVersion(buf[1]));
        }
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&buf[4..20]);
        Ok(SessionId(sid))
    }

    pub fn decode_and_verify(buf: &[u8], key: &SessionKey) -> Result<Self, ProtoError> {
        let session_id = Self::peek_session_id(buf)?;
        let expected_tag: [u8; 16] = buf[40..56].try_into().unwrap();
        if !verify_hmac_tag_16(key.as_bytes(), &buf[0..40], &expected_tag) {
            return Err(ProtoError::AuthFailed);
        }
        let kind = PathControlKind::try_from(buf[2])?;
        let priority = PathPriority::try_from(buf[3])?;
        let path_id = u32::from_be_bytes(buf[20..24].try_into().unwrap());
        let nonce = u64::from_be_bytes(buf[24..32].try_into().unwrap());
        let timestamp_ms = u64::from_be_bytes(buf[32..40].try_into().unwrap());
        Ok(Self {
            kind,
            priority,
            session_id,
            path_id,
            nonce,
            timestamp_ms,
        })
    }
}
