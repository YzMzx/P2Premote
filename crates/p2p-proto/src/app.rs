use crate::crypto::{hmac_tag_16, verify_hmac_tag_16, SessionId};
use crate::ProtoError;
use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::IoSlice;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const DGRAM_TAG_VIDEO: u8 = 0x01;
pub const DGRAM_TAG_AUDIO: u8 = 0x02;
pub const DGRAM_TAG_MOUSE_MOVE: u8 = 0x03;
pub const DGRAM_TAG_NET_PROBE: u8 = 0x04;
pub const DGRAM_TAG_CURSOR: u8 = 0x05;

pub const MAX_AUTH_CTRL_FRAME: usize = 65_536;
pub const MAX_INPUT_FRAME: usize = 256;
pub const MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
pub const MAX_FILE_CHUNK_BYTES: usize = 256 * 1024; // 256 KiB
pub const MAX_VIDEO_STREAM_FRAME: usize = 8 * 1024 * 1024; // 8 MiB per encoded frame

/// Wire header size of `AppDatagram::VideoChunk`.
pub const VIDEO_CHUNK_HEADER_LEN: usize = 19;
/// Wire header size of a `StreamKind::VideoStream` uni-stream: `[StreamKind (1B)][gop_id: u64 BE (8B)]`.
pub const VIDEO_STREAM_HEADER_LEN: usize = 9;
/// Wire header size of each framed packet inside `StreamKind::VideoStream`.
pub const VIDEO_STREAM_FRAME_HEADER_LEN: usize = 18;

/// Recommended payload per VideoChunk inside a SAFE_QUIC_MTU (1200B) QUIC Datagram.
pub const DEFAULT_VIDEO_CHUNK_PAYLOAD: usize = 1080;

/// QUIC stream priority tiers (`quinn::SendStream::set_priority`; higher values transmit first).
pub const STREAM_PRIORITY_AUTH_CONTROL: i32 = 100;
pub const STREAM_PRIORITY_INPUT_RELIABLE: i32 = 100;
pub const STREAM_PRIORITY_VIDEO_ACTIVE: i32 = 50;
pub const STREAM_PRIORITY_VIDEO_STALE: i32 = -10;
pub const STREAM_PRIORITY_CLIPBOARD: i32 = 0;
pub const STREAM_PRIORITY_FILE_TRANSFER: i32 = -50;

/// QUIC application error codes for `StreamKind::VideoStream` STOP_SENDING / RESET_STREAM.
pub const VIDEO_STREAM_ERR_UNAUTHORIZED: u32 = 0x02;
pub const VIDEO_STREAM_ERR_SUPERSEDED: u32 = 0x10;

/// Permission bitmask negotiated on the AuthControl stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionBits(pub u32);

impl PermissionBits {
    pub const VIEW_SCREEN: u32 = 1 << 0;
    pub const INPUT_CONTROL: u32 = 1 << 1;
    pub const CLIPBOARD: u32 = 1 << 2;
    pub const FILE_TRANSFER: u32 = 1 << 3;
    pub const AUDIO: u32 = 1 << 4;
    pub const ALL: Self = Self(
        Self::VIEW_SCREEN
            | Self::INPUT_CONTROL
            | Self::CLIPBOARD
            | Self::FILE_TRANSFER
            | Self::AUDIO,
    );

    pub const fn contains(self, flag: u32) -> bool {
        (self.0 & flag) == flag
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum VideoCodec {
    H264 = 1,
    H265 = 2,
    Av1 = 3,
    Vp9 = 4,
    Jpeg = 5,
    RawRgba = 10,
}

impl TryFrom<u8> for VideoCodec {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::H264),
            2 => Ok(Self::H265),
            3 => Ok(Self::Av1),
            4 => Ok(Self::Vp9),
            5 => Ok(Self::Jpeg),
            10 => Ok(Self::RawRgba),
            _ => Err(ProtoError::InvalidField("video_codec")),
        }
    }
}

pub const VIDEO_FLAG_KEYFRAME: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AudioCodec {
    Opus = 1,
    Pcm16 = 2,
}

impl TryFrom<u8> for AudioCodec {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::Opus),
            2 => Ok(Self::Pcm16),
            _ => Err(ProtoError::InvalidField("audio_codec")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MouseMoveMode {
    /// x, y in 0..=65535 normalized screen coordinates.
    AbsoluteNormalized = 1,
    /// Signed relative mouse movement delta.
    RelativeDelta = 2,
}

impl TryFrom<u8> for MouseMoveMode {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::AbsoluteNormalized),
            2 => Ok(Self::RelativeDelta),
            _ => Err(ProtoError::InvalidField("mouse_move_mode")),
        }
    }
}

/// Unreliable, low-latency QUIC Datagram (RFC 9221) payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppDatagram {
    /// Fragment of an encoded screen video frame.
    VideoChunk {
        frame_id: u32,
        pts_us: u64,
        codec: VideoCodec,
        flags: u8,
        chunk_idx: u16,
        chunk_count: u16,
        payload: Bytes,
    },
    /// Real-time audio packet (Opus/PCM).
    AudioFrame {
        seq: u32,
        pts_us: u64,
        codec: AudioCodec,
        channels: u8,
        sample_rate_khz: u8,
        payload: Bytes,
    },
    /// Low-latency mouse pointer movement (newer seq supersedes older).
    MouseMove {
        seq: u32,
        mode: MouseMoveMode,
        display_id: u8,
        x: i32,
        y: i32,
    },
    /// End-to-end QUIC datagram network probe (RTT / jitter / loss / MTU).
    NetProbe {
        probe_id: u32,
        is_ack: bool,
        send_ts_us: u64,
        peer_rx_ts_us: u64,
        padding_len: u16,
    },
    /// Ultra-low-latency hardware pointer position & visibility (Host -> Client, 14 bytes).
    CursorState {
        seq: u32,
        visible: bool,
        x_norm: u16,
        y_norm: u16,
        shape_id: u32,
    },
}

impl AppDatagram {
    pub fn encode(&self) -> Bytes {
        match self {
            Self::VideoChunk {
                frame_id,
                pts_us,
                codec,
                flags,
                chunk_idx,
                chunk_count,
                payload,
            } => {
                let mut out = Vec::with_capacity(19 + payload.len());
                out.push(DGRAM_TAG_VIDEO);
                out.extend_from_slice(&frame_id.to_be_bytes());
                out.extend_from_slice(&pts_us.to_be_bytes());
                out.push(*codec as u8);
                out.push(*flags);
                out.extend_from_slice(&chunk_idx.to_be_bytes());
                out.extend_from_slice(&chunk_count.to_be_bytes());
                out.extend_from_slice(payload);
                Bytes::from(out)
            }
            Self::AudioFrame {
                seq,
                pts_us,
                codec,
                channels,
                sample_rate_khz,
                payload,
            } => {
                let mut out = Vec::with_capacity(16 + payload.len());
                out.push(DGRAM_TAG_AUDIO);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&pts_us.to_be_bytes());
                out.push(*codec as u8);
                out.push(*channels);
                out.push(*sample_rate_khz);
                out.extend_from_slice(payload);
                Bytes::from(out)
            }
            Self::MouseMove {
                seq,
                mode,
                display_id,
                x,
                y,
            } => {
                let mut out = Vec::with_capacity(15);
                out.push(DGRAM_TAG_MOUSE_MOVE);
                out.extend_from_slice(&seq.to_be_bytes());
                out.push(*mode as u8);
                out.push(*display_id);
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
                Bytes::from(out)
            }
            Self::NetProbe {
                probe_id,
                is_ack,
                send_ts_us,
                peer_rx_ts_us,
                padding_len,
            } => {
                let pad = (*padding_len as usize).min(1024);
                let mut out = Vec::with_capacity(24 + pad);
                out.push(DGRAM_TAG_NET_PROBE);
                out.extend_from_slice(&probe_id.to_be_bytes());
                out.push(u8::from(*is_ack));
                out.extend_from_slice(&send_ts_us.to_be_bytes());
                out.extend_from_slice(&peer_rx_ts_us.to_be_bytes());
                out.extend_from_slice(&(pad as u16).to_be_bytes());
                out.resize(24 + pad, 0u8);
                Bytes::from(out)
            }
            Self::CursorState {
                seq,
                visible,
                x_norm,
                y_norm,
                shape_id,
            } => {
                let mut out = Vec::with_capacity(14);
                out.push(DGRAM_TAG_CURSOR);
                out.extend_from_slice(&seq.to_be_bytes());
                out.push(u8::from(*visible));
                out.extend_from_slice(&x_norm.to_be_bytes());
                out.extend_from_slice(&y_norm.to_be_bytes());
                out.extend_from_slice(&shape_id.to_be_bytes());
                Bytes::from(out)
            }
        }
    }

    pub fn decode(data: Bytes) -> Result<Self, ProtoError> {
        let Some(&tag) = data.first() else {
            return Err(ProtoError::TooShort {
                expected: 1,
                actual: 0,
            });
        };
        match tag {
            DGRAM_TAG_VIDEO => {
                if data.len() < 19 {
                    return Err(ProtoError::TooShort {
                        expected: 19,
                        actual: data.len(),
                    });
                }
                let frame_id = u32::from_be_bytes(data[1..5].try_into().unwrap());
                let pts_us = u64::from_be_bytes(data[5..13].try_into().unwrap());
                let codec = VideoCodec::try_from(data[13])?;
                let flags = data[14];
                let chunk_idx = u16::from_be_bytes([data[15], data[16]]);
                let chunk_count = u16::from_be_bytes([data[17], data[18]]);
                if chunk_count == 0 || chunk_idx >= chunk_count {
                    return Err(ProtoError::InvalidField("video_chunk_index"));
                }
                let payload = data.slice(19..);
                Ok(Self::VideoChunk {
                    frame_id,
                    pts_us,
                    codec,
                    flags,
                    chunk_idx,
                    chunk_count,
                    payload,
                })
            }
            DGRAM_TAG_AUDIO => {
                if data.len() < 16 {
                    return Err(ProtoError::TooShort {
                        expected: 16,
                        actual: data.len(),
                    });
                }
                let seq = u32::from_be_bytes(data[1..5].try_into().unwrap());
                let pts_us = u64::from_be_bytes(data[5..13].try_into().unwrap());
                let codec = AudioCodec::try_from(data[13])?;
                let channels = data[14];
                let sample_rate_khz = data[15];
                let payload = data.slice(16..);
                Ok(Self::AudioFrame {
                    seq,
                    pts_us,
                    codec,
                    channels,
                    sample_rate_khz,
                    payload,
                })
            }
            DGRAM_TAG_MOUSE_MOVE => {
                if data.len() < 15 {
                    return Err(ProtoError::TooShort {
                        expected: 15,
                        actual: data.len(),
                    });
                }
                let seq = u32::from_be_bytes(data[1..5].try_into().unwrap());
                let mode = MouseMoveMode::try_from(data[5])?;
                let display_id = data[6];
                let x = i32::from_be_bytes(data[7..11].try_into().unwrap());
                let y = i32::from_be_bytes(data[11..15].try_into().unwrap());
                Ok(Self::MouseMove {
                    seq,
                    mode,
                    display_id,
                    x,
                    y,
                })
            }
            DGRAM_TAG_NET_PROBE => {
                if data.len() < 24 {
                    return Err(ProtoError::TooShort {
                        expected: 24,
                        actual: data.len(),
                    });
                }
                let probe_id = u32::from_be_bytes(data[1..5].try_into().unwrap());
                let is_ack = data[5] != 0;
                let send_ts_us = u64::from_be_bytes(data[6..14].try_into().unwrap());
                let peer_rx_ts_us = u64::from_be_bytes(data[14..22].try_into().unwrap());
                let padding_len = u16::from_be_bytes([data[22], data[23]]);
                Ok(Self::NetProbe {
                    probe_id,
                    is_ack,
                    send_ts_us,
                    peer_rx_ts_us,
                    padding_len,
                })
            }
            DGRAM_TAG_CURSOR => {
                if data.len() < 14 {
                    return Err(ProtoError::TooShort {
                        expected: 14,
                        actual: data.len(),
                    });
                }
                Ok(Self::CursorState {
                    seq: u32::from_be_bytes(data[1..5].try_into().unwrap()),
                    visible: data[5] != 0,
                    x_norm: u16::from_be_bytes([data[6], data[7]]),
                    y_norm: u16::from_be_bytes([data[8], data[9]]),
                    shape_id: u32::from_be_bytes(data[10..14].try_into().unwrap()),
                })
            }
            other => Err(ProtoError::InvalidKind(other)),
        }
    }
}

/// Encodes an entire video frame directly into MTU-safe wire-ready QUIC Datagram `Bytes`
/// using a single pre-allocated contiguous `BytesMut` slab + zero-copy `split_to().freeze()`.
///
/// Eliminates the double allocation & double copy of `fragment_video_frame()` + `encode()`.
pub fn encode_video_frame_datagrams(
    frame_id: u32,
    pts_us: u64,
    codec: VideoCodec,
    is_keyframe: bool,
    frame_data: &[u8],
    max_chunk_payload: usize,
) -> Result<Vec<Bytes>, ProtoError> {
    let chunk_size = max_chunk_payload.max(64);
    let flags = if is_keyframe { VIDEO_FLAG_KEYFRAME } else { 0 };

    let total = if frame_data.is_empty() {
        1
    } else {
        frame_data.len().div_ceil(chunk_size)
    };
    if total > u16::MAX as usize {
        return Err(ProtoError::PayloadTooLarge {
            actual: frame_data.len(),
            max: chunk_size * (u16::MAX as usize),
        });
    }

    let chunk_count = total as u16;
    let total_wire_bytes = total * VIDEO_CHUNK_HEADER_LEN + frame_data.len();
    let mut slab = BytesMut::with_capacity(total_wire_bytes);
    let mut prefix = [0u8; 15];
    prefix[0] = DGRAM_TAG_VIDEO;
    prefix[1..5].copy_from_slice(&frame_id.to_be_bytes());
    prefix[5..13].copy_from_slice(&pts_us.to_be_bytes());
    prefix[13] = codec as u8;
    prefix[14] = flags;
    let chunk_count_be = chunk_count.to_be_bytes();

    let mut out = Vec::with_capacity(total);
    if frame_data.is_empty() {
        slab.put_slice(&prefix);
        slab.put_slice(&0u16.to_be_bytes());
        slab.put_slice(&chunk_count_be);
        out.push(slab.split_to(VIDEO_CHUNK_HEADER_LEN).freeze());
        return Ok(out);
    }

    for (i, slice) in frame_data.chunks(chunk_size).enumerate() {
        let pkt_len = VIDEO_CHUNK_HEADER_LEN + slice.len();
        slab.put_slice(&prefix);
        slab.put_slice(&(i as u16).to_be_bytes());
        slab.put_slice(&chunk_count_be);
        slab.put_slice(slice);
        out.push(slab.split_to(pkt_len).freeze());
    }
    Ok(out)
}

/// Splits an encoded video frame into MTU-safe `AppDatagram::VideoChunk` packets.
/// Shares a single backing `Bytes` allocation across all chunks via zero-copy slicing.
pub fn fragment_video_frame(
    frame_id: u32,
    pts_us: u64,
    codec: VideoCodec,
    is_keyframe: bool,
    frame_data: &[u8],
    max_chunk_payload: usize,
) -> Result<Vec<AppDatagram>, ProtoError> {
    let chunk_size = max_chunk_payload.max(64);
    let flags = if is_keyframe { VIDEO_FLAG_KEYFRAME } else { 0 };
    if frame_data.is_empty() {
        return Ok(vec![AppDatagram::VideoChunk {
            frame_id,
            pts_us,
            codec,
            flags,
            chunk_idx: 0,
            chunk_count: 1,
            payload: Bytes::new(),
        }]);
    }
    let total = frame_data.len().div_ceil(chunk_size);
    if total > u16::MAX as usize {
        return Err(ProtoError::PayloadTooLarge {
            actual: frame_data.len(),
            max: chunk_size * (u16::MAX as usize),
        });
    }
    let chunk_count = total as u16;
    let shared = Bytes::copy_from_slice(frame_data);
    let mut out = Vec::with_capacity(total);
    let mut offset = 0usize;
    for i in 0..total {
        let end = (offset + chunk_size).min(shared.len());
        out.push(AppDatagram::VideoChunk {
            frame_id,
            pts_us,
            codec,
            flags,
            chunk_idx: i as u16,
            chunk_count,
            payload: shared.slice(offset..end),
        });
        offset = end;
    }
    Ok(out)
}

// ============================================================================
// Reliable Ordered QUIC Streams (per-domain stream isolation, zero cross-HoL)
// ============================================================================

/// 1-byte header written at the start of every QUIC Stream to identify its channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamKind {
    /// Authorization handshake & remote-control commands.
    AuthControl = 0x01,
    /// Reliable keyboard, mouse buttons, and scroll wheel events.
    InputReliable = 0x02,
    /// Bidirectional clipboard synchronization.
    ClipboardSync = 0x03,
    /// Dedicated stream per file transfer.
    FileTransfer = 0x04,
    /// Reliable ordered low-latency video stream (per-GOP H.264 / full-frame JPEG, eliminates datagram burst loss).
    VideoStream = 0x05,
}

impl TryFrom<u8> for StreamKind {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::AuthControl),
            0x02 => Ok(Self::InputReliable),
            0x03 => Ok(Self::ClipboardSync),
            0x04 => Ok(Self::FileTransfer),
            0x05 => Ok(Self::VideoStream),
            other => Err(ProtoError::InvalidKind(other)),
        }
    }
}

pub async fn write_stream_kind<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: StreamKind,
) -> Result<(), ProtoError> {
    writer.write_all(&[kind as u8]).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_stream_kind<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<StreamKind, ProtoError> {
    let mut b = [0u8; 1];
    reader.read_exact(&mut b).await?;
    StreamKind::try_from(b[0])
}

/// Computes HMAC-SHA256(access_secret, session_id || challenge_nonce)[0..16] for AuthResponse.
pub fn compute_auth_response_hmac(
    access_secret: &str,
    session_id: &SessionId,
    challenge_nonce: &[u8; 32],
) -> String {
    let mut msg = [0u8; 48];
    msg[0..16].copy_from_slice(session_id.as_bytes());
    msg[16..48].copy_from_slice(challenge_nonce);
    hex::encode(hmac_tag_16(access_secret.as_bytes(), &msg))
}

pub fn verify_auth_response_hmac(
    access_secret: &str,
    session_id: &SessionId,
    challenge_nonce: &[u8; 32],
    response_hex: &str,
) -> bool {
    let Ok(raw) = hex::decode(response_hex) else {
        return false;
    };
    let Ok(tag): Result<[u8; 16], _> = raw.try_into() else {
        return false;
    };
    let mut msg = [0u8; 48];
    msg[0..16].copy_from_slice(session_id.as_bytes());
    msg[16..48].copy_from_slice(challenge_nonce);
    verify_hmac_tag_16(access_secret.as_bytes(), &msg, &tag)
}

/// Messages carried over `StreamKind::AuthControl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthControlMsg {
    AuthChallenge {
        nonce_hex: String,
        required_permissions: PermissionBits,
    },
    AuthResponse {
        client_name: String,
        auth_hmac_hex: String,
        requested_permissions: PermissionBits,
    },
    AuthResult {
        accepted: bool,
        granted_permissions: PermissionBits,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    RequestKeyframe,
    SetVideoProfile {
        width: u16,
        height: u16,
        fps: u8,
        bitrate_kbps: u32,
        codec: VideoCodec,
    },
    SwitchDisplay {
        display_id: u8,
    },
    SetAudioEnabled {
        enabled: bool,
    },
    ControlNotice {
        code: String,
        message: String,
    },
    /// Hardware pointer RGBA bitmap update (RLE-compressed hex, sent only when cursor shape changes).
    CursorShape {
        shape_id: u32,
        width: u16,
        height: u16,
        hotspot_x: u16,
        hotspot_y: u16,
        rgba_rle_hex: String,
    },
    Disconnect {
        reason: String,
    },
}

pub async fn write_auth_control_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &AuthControlMsg,
) -> Result<(), ProtoError> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_AUTH_CTRL_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: bytes.len(),
            max: MAX_AUTH_CTRL_FRAME,
        });
    }
    writer.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_auth_control_msg<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<AuthControlMsg, ProtoError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_AUTH_CTRL_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: len,
            max: MAX_AUTH_CTRL_FRAME,
        });
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

/// Mouse button codes for `StreamKind::InputReliable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MouseButton {
    Left = 1,
    Right = 2,
    Middle = 3,
    Back = 4,
    Forward = 5,
}

impl TryFrom<u8> for MouseButton {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::Left),
            2 => Ok(Self::Right),
            3 => Ok(Self::Middle),
            4 => Ok(Self::Back),
            5 => Ok(Self::Forward),
            _ => Err(ProtoError::InvalidField("mouse_button")),
        }
    }
}

/// Reliable ordered keyboard & mouse button events carried over `StreamKind::InputReliable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReliableInputEvent {
    Key {
        seq: u32,
        scancode: u32,
        keycode: u32,
        pressed: bool,
        modifiers: u8,
    },
    MouseButton {
        seq: u32,
        button: MouseButton,
        pressed: bool,
        display_id: u8,
        x_norm: u16,
        y_norm: u16,
    },
    MouseWheel {
        seq: u32,
        dx: i16,
        dy: i16,
    },
}

impl ReliableInputEvent {
    pub fn encode(&self) -> Vec<u8> {
        match *self {
            Self::Key {
                seq,
                scancode,
                keycode,
                pressed,
                modifiers,
            } => {
                let mut out = Vec::with_capacity(15);
                out.push(0x01);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&scancode.to_be_bytes());
                out.extend_from_slice(&keycode.to_be_bytes());
                out.push(u8::from(pressed));
                out.push(modifiers);
                out
            }
            Self::MouseButton {
                seq,
                button,
                pressed,
                display_id,
                x_norm,
                y_norm,
            } => {
                let mut out = Vec::with_capacity(12);
                out.push(0x02);
                out.extend_from_slice(&seq.to_be_bytes());
                out.push(button as u8);
                out.push(u8::from(pressed));
                out.push(display_id);
                out.extend_from_slice(&x_norm.to_be_bytes());
                out.extend_from_slice(&y_norm.to_be_bytes());
                out
            }
            Self::MouseWheel { seq, dx, dy } => {
                let mut out = Vec::with_capacity(9);
                out.push(0x03);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&dx.to_be_bytes());
                out.extend_from_slice(&dy.to_be_bytes());
                out
            }
        }
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let Some(&kind) = buf.first() else {
            return Err(ProtoError::TooShort {
                expected: 1,
                actual: 0,
            });
        };
        match kind {
            0x01 => {
                if buf.len() < 15 {
                    return Err(ProtoError::TooShort {
                        expected: 15,
                        actual: buf.len(),
                    });
                }
                Ok(Self::Key {
                    seq: u32::from_be_bytes(buf[1..5].try_into().unwrap()),
                    scancode: u32::from_be_bytes(buf[5..9].try_into().unwrap()),
                    keycode: u32::from_be_bytes(buf[9..13].try_into().unwrap()),
                    pressed: buf[13] != 0,
                    modifiers: buf[14],
                })
            }
            0x02 => {
                if buf.len() < 12 {
                    return Err(ProtoError::TooShort {
                        expected: 12,
                        actual: buf.len(),
                    });
                }
                Ok(Self::MouseButton {
                    seq: u32::from_be_bytes(buf[1..5].try_into().unwrap()),
                    button: MouseButton::try_from(buf[5])?,
                    pressed: buf[6] != 0,
                    display_id: buf[7],
                    x_norm: u16::from_be_bytes([buf[8], buf[9]]),
                    y_norm: u16::from_be_bytes([buf[10], buf[11]]),
                })
            }
            0x03 => {
                if buf.len() < 9 {
                    return Err(ProtoError::TooShort {
                        expected: 9,
                        actual: buf.len(),
                    });
                }
                Ok(Self::MouseWheel {
                    seq: u32::from_be_bytes(buf[1..5].try_into().unwrap()),
                    dx: i16::from_be_bytes([buf[5], buf[6]]),
                    dy: i16::from_be_bytes([buf[7], buf[8]]),
                })
            }
            other => Err(ProtoError::InvalidKind(other)),
        }
    }
}

pub async fn write_reliable_input<W: AsyncWrite + Unpin>(
    writer: &mut W,
    evt: &ReliableInputEvent,
) -> Result<(), ProtoError> {
    let raw = evt.encode();
    writer.write_all(&(raw.len() as u16).to_be_bytes()).await?;
    writer.write_all(&raw).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_reliable_input<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ReliableInputEvent, ProtoError> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len > MAX_INPUT_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: len,
            max: MAX_INPUT_FRAME,
        });
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    ReliableInputEvent::decode(&buf)
}

/// Clipboard MIME types carried over `StreamKind::ClipboardSync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ClipboardMime {
    TextUtf8 = 1,
    Html = 2,
    PngImage = 3,
}

impl TryFrom<u8> for ClipboardMime {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::TextUtf8),
            2 => Ok(Self::Html),
            3 => Ok(Self::PngImage),
            _ => Err(ProtoError::InvalidField("clipboard_mime")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardSyncMsg {
    pub revision: u64,
    pub mime: ClipboardMime,
    pub sha256: [u8; 32],
    pub data: Bytes,
}

impl ClipboardSyncMsg {
    pub fn new(revision: u64, mime: ClipboardMime, data: impl Into<Bytes>) -> Self {
        let data = data.into();
        let digest = Sha256::digest(&data);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&digest);
        Self {
            revision,
            mime,
            sha256,
            data,
        }
    }

    pub fn verify_digest(&self) -> bool {
        let digest = Sha256::digest(&self.data);
        digest.as_slice() == self.sha256
    }
}

pub async fn write_clipboard_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ClipboardSyncMsg,
) -> Result<(), ProtoError> {
    if msg.data.len() > MAX_CLIPBOARD_BYTES {
        return Err(ProtoError::PayloadTooLarge {
            actual: msg.data.len(),
            max: MAX_CLIPBOARD_BYTES,
        });
    }
    let mut hdr = [0u8; 8 + 1 + 32 + 4];
    hdr[0..8].copy_from_slice(&msg.revision.to_be_bytes());
    hdr[8] = msg.mime as u8;
    hdr[9..41].copy_from_slice(&msg.sha256);
    hdr[41..45].copy_from_slice(&(msg.data.len() as u32).to_be_bytes());
    writer.write_all(&hdr).await?;
    writer.write_all(&msg.data).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_clipboard_msg<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ClipboardSyncMsg, ProtoError> {
    let mut hdr = [0u8; 45];
    reader.read_exact(&mut hdr).await?;
    let revision = u64::from_be_bytes(hdr[0..8].try_into().unwrap());
    let mime = ClipboardMime::try_from(hdr[8])?;
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&hdr[9..41]);
    let len = u32::from_be_bytes(hdr[41..45].try_into().unwrap()) as usize;
    if len > MAX_CLIPBOARD_BYTES {
        return Err(ProtoError::PayloadTooLarge {
            actual: len,
            max: MAX_CLIPBOARD_BYTES,
        });
    }
    let mut data = vec![0u8; len];
    reader.read_exact(&mut data).await?;
    let msg = ClipboardSyncMsg {
        revision,
        mime,
        sha256,
        data: Bytes::from(data),
    };
    if !msg.verify_digest() {
        return Err(ProtoError::AuthFailed);
    }
    Ok(msg)
}

/// Frames carried over a dedicated `StreamKind::FileTransfer` bidirectional stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTransferFrame {
    Offer {
        transfer_id: u64,
        file_name: String,
        total_size: u64,
        sha256: [u8; 32],
    },
    Accept {
        transfer_id: u64,
        start_offset: u64,
    },
    Reject {
        transfer_id: u64,
        reason: String,
    },
    Chunk {
        offset: u64,
        data: Bytes,
    },
    Complete {
        transfer_id: u64,
        total_bytes: u64,
        sha256: [u8; 32],
    },
    Verified {
        transfer_id: u64,
        ok: bool,
        message: String,
    },
}

pub async fn write_file_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &FileTransferFrame,
) -> Result<(), ProtoError> {
    match frame {
        FileTransferFrame::Offer {
            transfer_id,
            file_name,
            total_size,
            sha256,
        } => {
            let name_bytes = file_name.as_bytes();
            if name_bytes.len() > 4096 {
                return Err(ProtoError::PayloadTooLarge {
                    actual: name_bytes.len(),
                    max: 4096,
                });
            }
            let body_len = 8 + 8 + 32 + 2 + name_bytes.len();
            writer.write_all(&[0x01]).await?;
            writer.write_all(&(body_len as u32).to_be_bytes()).await?;
            writer.write_all(&transfer_id.to_be_bytes()).await?;
            writer.write_all(&total_size.to_be_bytes()).await?;
            writer.write_all(sha256).await?;
            writer.write_all(&(name_bytes.len() as u16).to_be_bytes()).await?;
            writer.write_all(name_bytes).await?;
        }
        FileTransferFrame::Accept {
            transfer_id,
            start_offset,
        } => {
            writer.write_all(&[0x02]).await?;
            writer.write_all(&16u32.to_be_bytes()).await?;
            writer.write_all(&transfer_id.to_be_bytes()).await?;
            writer.write_all(&start_offset.to_be_bytes()).await?;
        }
        FileTransferFrame::Reject {
            transfer_id,
            reason,
        } => {
            let r = reason.as_bytes();
            let body_len = 8 + r.len();
            writer.write_all(&[0x03]).await?;
            writer.write_all(&(body_len as u32).to_be_bytes()).await?;
            writer.write_all(&transfer_id.to_be_bytes()).await?;
            writer.write_all(r).await?;
        }
        FileTransferFrame::Chunk { offset, data } => {
            if data.len() > MAX_FILE_CHUNK_BYTES {
                return Err(ProtoError::PayloadTooLarge {
                    actual: data.len(),
                    max: MAX_FILE_CHUNK_BYTES,
                });
            }
            let body_len = 8 + data.len();
            writer.write_all(&[0x04]).await?;
            writer.write_all(&(body_len as u32).to_be_bytes()).await?;
            writer.write_all(&offset.to_be_bytes()).await?;
            writer.write_all(data).await?;
        }
        FileTransferFrame::Complete {
            transfer_id,
            total_bytes,
            sha256,
        } => {
            writer.write_all(&[0x05]).await?;
            writer.write_all(&48u32.to_be_bytes()).await?;
            writer.write_all(&transfer_id.to_be_bytes()).await?;
            writer.write_all(&total_bytes.to_be_bytes()).await?;
            writer.write_all(sha256).await?;
        }
        FileTransferFrame::Verified {
            transfer_id,
            ok,
            message,
        } => {
            let m = message.as_bytes();
            let body_len = 8 + 1 + m.len();
            writer.write_all(&[0x06]).await?;
            writer.write_all(&(body_len as u32).to_be_bytes()).await?;
            writer.write_all(&transfer_id.to_be_bytes()).await?;
            writer.write_all(&[u8::from(*ok)]).await?;
            writer.write_all(m).await?;
        }
    }
    writer.flush().await?;
    Ok(())
}

pub async fn read_file_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<FileTransferFrame, ProtoError> {
    let mut hdr = [0u8; 5];
    reader.read_exact(&mut hdr).await?;
    let kind = hdr[0];
    let body_len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    if body_len > MAX_FILE_CHUNK_BYTES + 64 {
        return Err(ProtoError::PayloadTooLarge {
            actual: body_len,
            max: MAX_FILE_CHUNK_BYTES + 64,
        });
    }
    let mut buf = vec![0u8; body_len];
    reader.read_exact(&mut buf).await?;

    match kind {
        0x01 => {
            if buf.len() < 50 {
                return Err(ProtoError::TooShort {
                    expected: 50,
                    actual: buf.len(),
                });
            }
            let transfer_id = u64::from_be_bytes(buf[0..8].try_into().unwrap());
            let total_size = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(&buf[16..48]);
            let name_len = u16::from_be_bytes([buf[48], buf[49]]) as usize;
            if buf.len() < 50 + name_len {
                return Err(ProtoError::TooShort {
                    expected: 50 + name_len,
                    actual: buf.len(),
                });
            }
            let file_name = String::from_utf8(buf[50..50 + name_len].to_vec())
                .map_err(|_| ProtoError::InvalidField("file_name_utf8"))?;
            Ok(FileTransferFrame::Offer {
                transfer_id,
                file_name,
                total_size,
                sha256,
            })
        }
        0x02 => {
            if buf.len() < 16 {
                return Err(ProtoError::TooShort {
                    expected: 16,
                    actual: buf.len(),
                });
            }
            Ok(FileTransferFrame::Accept {
                transfer_id: u64::from_be_bytes(buf[0..8].try_into().unwrap()),
                start_offset: u64::from_be_bytes(buf[8..16].try_into().unwrap()),
            })
        }
        0x03 => {
            if buf.len() < 8 {
                return Err(ProtoError::TooShort {
                    expected: 8,
                    actual: buf.len(),
                });
            }
            let transfer_id = u64::from_be_bytes(buf[0..8].try_into().unwrap());
            let reason = String::from_utf8_lossy(&buf[8..]).into_owned();
            Ok(FileTransferFrame::Reject {
                transfer_id,
                reason,
            })
        }
        0x04 => {
            if buf.len() < 8 {
                return Err(ProtoError::TooShort {
                    expected: 8,
                    actual: buf.len(),
                });
            }
            let offset = u64::from_be_bytes(buf[0..8].try_into().unwrap());
            let data = Bytes::copy_from_slice(&buf[8..]);
            Ok(FileTransferFrame::Chunk { offset, data })
        }
        0x05 => {
            if buf.len() < 48 {
                return Err(ProtoError::TooShort {
                    expected: 48,
                    actual: buf.len(),
                });
            }
            let transfer_id = u64::from_be_bytes(buf[0..8].try_into().unwrap());
            let total_bytes = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(&buf[16..48]);
            Ok(FileTransferFrame::Complete {
                transfer_id,
                total_bytes,
                sha256,
            })
        }
        0x06 => {
            if buf.len() < 9 {
                return Err(ProtoError::TooShort {
                    expected: 9,
                    actual: buf.len(),
                });
            }
            let transfer_id = u64::from_be_bytes(buf[0..8].try_into().unwrap());
            let ok = buf[8] != 0;
            let message = String::from_utf8_lossy(&buf[9..]).into_owned();
            Ok(FileTransferFrame::Verified {
                transfer_id,
                ok,
                message,
            })
        }
        other => Err(ProtoError::InvalidKind(other)),
    }
}

/// Complete encoded video frame carried over a reliable `StreamKind::VideoStream` QUIC uni-stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoStreamFrame {
    pub frame_id: u32,
    pub pts_us: u64,
    pub codec: VideoCodec,
    pub is_keyframe: bool,
    pub payload: Bytes,
}

/// Encodes the 9-byte `StreamKind::VideoStream` uni-stream header:
/// `[StreamKind::VideoStream (1B)][gop_id: u64 BE (8B)]`.
#[inline]
pub fn encode_video_stream_header(gop_id: u64) -> [u8; VIDEO_STREAM_HEADER_LEN] {
    let mut buf = [0u8; VIDEO_STREAM_HEADER_LEN];
    buf[0] = StreamKind::VideoStream as u8;
    buf[1..9].copy_from_slice(&gop_id.to_be_bytes());
    buf
}

/// Writes `[StreamKind::VideoStream][gop_id]` in a single write.
pub async fn write_video_stream_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    gop_id: u64,
) -> Result<(), ProtoError> {
    let hdr = encode_video_stream_header(gop_id);
    writer.write_all(&hdr).await?;
    Ok(())
}

/// Reads the 8-byte monotonic `gop_id` immediately following `StreamKind::VideoStream`.
pub async fn read_video_stream_gop_id<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<u64, ProtoError> {
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf).await?;
    Ok(u64::from_be_bytes(buf))
}

/// Encodes the 18-byte per-frame header for `StreamKind::VideoStream`:
/// `[u32 payload_len][u32 frame_id][u64 pts_us][u8 codec][u8 flags]`.
#[inline]
pub fn encode_video_stream_frame_header(
    frame_id: u32,
    pts_us: u64,
    codec: VideoCodec,
    is_keyframe: bool,
    payload_len: usize,
) -> Result<[u8; VIDEO_STREAM_FRAME_HEADER_LEN], ProtoError> {
    if payload_len > MAX_VIDEO_STREAM_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: payload_len,
            max: MAX_VIDEO_STREAM_FRAME,
        });
    }
    let mut hdr = [0u8; VIDEO_STREAM_FRAME_HEADER_LEN];
    hdr[0..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    hdr[4..8].copy_from_slice(&frame_id.to_be_bytes());
    hdr[8..16].copy_from_slice(&pts_us.to_be_bytes());
    hdr[16] = codec as u8;
    hdr[17] = if is_keyframe { VIDEO_FLAG_KEYFRAME } else { 0 };
    Ok(hdr)
}

/// Writes a framed video packet on `StreamKind::VideoStream` using a single vectored submission:
/// `[u32 payload_len][u32 frame_id][u64 pts_us][u8 codec][u8 flags][payload]`.
///
/// Accepts `Bytes` so callers avoid extra copies; for `quinn::SendStream`, callers pair
/// `encode_video_stream_frame_header` with `SendStream::write_all_chunks(&mut [hdr, payload])`.
pub async fn write_video_stream_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame_id: u32,
    pts_us: u64,
    codec: VideoCodec,
    is_keyframe: bool,
    payload: Bytes,
) -> Result<(), ProtoError> {
    let hdr = encode_video_stream_frame_header(frame_id, pts_us, codec, is_keyframe, payload.len())?;
    if payload.is_empty() {
        writer.write_all(&hdr).await?;
        return Ok(());
    }
    let mut hdr_off = 0usize;
    let mut pay_off = 0usize;
    while hdr_off < hdr.len() || pay_off < payload.len() {
        let n = if hdr_off < hdr.len() {
            let bufs = [IoSlice::new(&hdr[hdr_off..]), IoSlice::new(&payload[pay_off..])];
            writer.write_vectored(&bufs).await?
        } else {
            writer.write(&payload[pay_off..]).await?
        };
        if n == 0 {
            return Err(ProtoError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole VideoStreamFrame",
            )));
        }
        let hdr_rem = hdr.len() - hdr_off;
        if n <= hdr_rem {
            hdr_off += n;
        } else {
            hdr_off = hdr.len();
            pay_off += n - hdr_rem;
        }
    }
    Ok(())
}

/// Reusable `BytesMut` slab pool for `StreamKind::VideoStream` receivers.
///
/// Eliminates per-frame `vec![0u8; payload_len]` allocations and zero-fill overhead:
/// `read_video_stream_frame_pooled` reads directly into uninitialized spare capacity via
/// `AsyncReadExt::read_buf` and yields zero-copy `Bytes` slices via `split_to().freeze()`.
#[derive(Debug, Clone)]
pub struct VideoFrameBufPool {
    slabs: Arc<Mutex<Vec<BytesMut>>>,
    initial_slab_cap: usize,
    max_pooled_slabs: usize,
    max_retained_cap: usize,
}

impl Default for VideoFrameBufPool {
    fn default() -> Self {
        Self::new(512 * 1024, 4, 4 * 1024 * 1024)
    }
}

impl VideoFrameBufPool {
    pub fn new(initial_slab_cap: usize, max_pooled_slabs: usize, max_retained_cap: usize) -> Self {
        Self {
            slabs: Arc::new(Mutex::new(Vec::with_capacity(max_pooled_slabs))),
            initial_slab_cap: initial_slab_cap.max(4096),
            max_pooled_slabs: max_pooled_slabs.max(1),
            max_retained_cap: max_retained_cap.max(initial_slab_cap.max(4096)),
        }
    }

    pub fn checkout(&self) -> PooledBytesMut {
        let slab = self
            .slabs
            .lock()
            .pop()
            .unwrap_or_else(|| BytesMut::with_capacity(self.initial_slab_cap));
        PooledBytesMut {
            slab: Some(slab),
            pool: self.clone(),
        }
    }

    pub fn pooled_count(&self) -> usize {
        self.slabs.lock().len()
    }

    fn checkin(&self, mut slab: BytesMut) {
        slab.clear();
        if slab.capacity() < 4096 || slab.capacity() > self.max_retained_cap {
            return;
        }
        let mut guard = self.slabs.lock();
        if guard.len() < self.max_pooled_slabs {
            guard.push(slab);
        }
    }
}

/// RAII guard for a checked-out `BytesMut` slab from `VideoFrameBufPool`.
pub struct PooledBytesMut {
    slab: Option<BytesMut>,
    pool: VideoFrameBufPool,
}

impl Deref for PooledBytesMut {
    type Target = BytesMut;
    fn deref(&self) -> &Self::Target {
        self.slab.as_ref().expect("PooledBytesMut slab present")
    }
}

impl DerefMut for PooledBytesMut {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.slab.as_mut().expect("PooledBytesMut slab present")
    }
}

impl Drop for PooledBytesMut {
    fn drop(&mut self) {
        if let Some(slab) = self.slab.take() {
            self.pool.checkin(slab);
        }
    }
}

/// Reads one framed video packet from `StreamKind::VideoStream` directly into a reusable
/// `BytesMut` slab without per-frame heap allocation or zero-initialization.
pub async fn read_video_stream_frame_pooled<R: AsyncRead + Unpin>(
    reader: &mut R,
    slab: &mut BytesMut,
) -> Result<VideoStreamFrame, ProtoError> {
    let mut hdr = [0u8; VIDEO_STREAM_FRAME_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    let payload_len = u32::from_be_bytes(hdr[0..4].try_into().unwrap()) as usize;
    if payload_len > MAX_VIDEO_STREAM_FRAME {
        return Err(ProtoError::PayloadTooLarge {
            actual: payload_len,
            max: MAX_VIDEO_STREAM_FRAME,
        });
    }
    let frame_id = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
    let pts_us = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
    let codec = VideoCodec::try_from(hdr[16])?;
    let is_keyframe = (hdr[17] & VIDEO_FLAG_KEYFRAME) != 0;

    let payload = if payload_len == 0 {
        Bytes::new()
    } else {
        slab.clear();
        slab.reserve(payload_len);
        let mut limited = reader.take(payload_len as u64);
        while slab.len() < payload_len {
            let n = limited.read_buf(slab).await?;
            if n == 0 {
                slab.clear();
                return Err(ProtoError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading VideoStreamFrame payload",
                )));
            }
        }
        slab.split_to(payload_len).freeze()
    };

    Ok(VideoStreamFrame {
        frame_id,
        pts_us,
        codec,
        is_keyframe,
        payload,
    })
}

/// Reads one framed video packet from `StreamKind::VideoStream` (convenience wrapper).
pub async fn read_video_stream_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<VideoStreamFrame, ProtoError> {
    let mut slab = BytesMut::new();
    read_video_stream_frame_pooled(reader, &mut slab).await
}

/// Compact RGBA8888 pixel-run RLE encoder for hardware cursor bitmaps.
/// Format: repeated `[run_len: u8 (1..=255), r, g, b, a]` (compresses typical 32x32 cursors by ~6-10x).
pub fn encode_rgba_rle(rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgba.len() / 4);
    let mut iter = rgba.chunks_exact(4);
    let Some(first) = iter.next() else {
        return out;
    };
    let mut cur = [first[0], first[1], first[2], first[3]];
    let mut count: u8 = 1;
    for px in iter {
        let p = [px[0], px[1], px[2], px[3]];
        if p == cur && count < 255 {
            count += 1;
        } else {
            out.push(count);
            out.extend_from_slice(&cur);
            cur = p;
            count = 1;
        }
    }
    out.push(count);
    out.extend_from_slice(&cur);
    out
}

/// Decodes `encode_rgba_rle` back into RGBA8888 bytes bounded by `max_pixels`.
pub fn decode_rgba_rle(rle: &[u8], max_pixels: usize) -> Result<Vec<u8>, ProtoError> {
    if rle.len() % 5 != 0 {
        return Err(ProtoError::InvalidField("cursor_rle_len"));
    }
    let mut out = Vec::with_capacity(max_pixels.min(64 * 64) * 4);
    let mut pixels = 0usize;
    for chunk in rle.chunks_exact(5) {
        let count = chunk[0] as usize;
        if count == 0 || pixels + count > max_pixels {
            return Err(ProtoError::InvalidField("cursor_rle_bounds"));
        }
        pixels += count;
        for _ in 0..count {
            out.extend_from_slice(&chunk[1..5]);
        }
    }
    Ok(out)
}
