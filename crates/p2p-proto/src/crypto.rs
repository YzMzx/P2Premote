use crate::relay::RelayRole;
use crate::ProtoError;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; 16]);

impl SessionId {
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn from_hex(s: &str) -> Result<Self, ProtoError> {
        let raw = hex::decode(s).map_err(|_| ProtoError::InvalidField("session_id_hex"))?;
        let arr: [u8; 16] = raw
            .try_into()
            .map_err(|_| ProtoError::InvalidField("session_id_len"))?;
        Ok(Self(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionId({})", &self.to_hex()[..12])
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for SessionId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SessionKey(pub [u8; 32]);

impl SessionKey {
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_hex(s: &str) -> Result<Self, ProtoError> {
        let raw = hex::decode(s).map_err(|_| ProtoError::InvalidField("session_key_hex"))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| ProtoError::InvalidField("session_key_len"))?;
        Ok(Self(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey([REDACTED])")
    }
}

/// SHA-256 fingerprint of a DER-encoded X.509 certificate.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertFingerprint(pub [u8; 32]);

impl CertFingerprint {
    pub fn from_der(der: &[u8]) -> Self {
        let digest = Sha256::digest(der);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, ProtoError> {
        let raw = hex::decode(s).map_err(|_| ProtoError::InvalidField("cert_fp_hex"))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| ProtoError::InvalidField("cert_fp_len"))?;
        Ok(Self(arr))
    }
}

impl fmt::Debug for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertFp({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for CertFingerprint {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for CertFingerprint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

pub fn hmac_tag_16(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

pub fn verify_hmac_tag_16(key: &[u8], data: &[u8], expected: &[u8; 16]) -> bool {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.verify_truncated_left(expected).is_ok()
}

/// Computes the 16-byte relay authentication tag for a given session, role, and expiry.
pub fn compute_relay_auth_tag(
    relay_secret: &[u8],
    session_id: &SessionId,
    role: RelayRole,
    expires_unix_sec: u64,
) -> [u8; 16] {
    let mut input = [0u8; 16 + 1 + 8];
    input[0..16].copy_from_slice(&session_id.0);
    input[16] = role as u8;
    input[17..25].copy_from_slice(&expires_unix_sec.to_be_bytes());
    hmac_tag_16(relay_secret, &input)
}

pub fn verify_relay_auth_tag(
    relay_secret: &[u8],
    session_id: &SessionId,
    role: RelayRole,
    expires_unix_sec: u64,
    tag: &[u8; 16],
) -> bool {
    let mut input = [0u8; 16 + 1 + 8];
    input[0..16].copy_from_slice(&session_id.0);
    input[16] = role as u8;
    input[17..25].copy_from_slice(&expires_unix_sec.to_be_bytes());
    verify_hmac_tag_16(relay_secret, &input, tag)
}

pub fn unix_timestamp_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
