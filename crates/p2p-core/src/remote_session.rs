use crate::node::{P2pSession, TlsSessionInfo};
use crate::path_manager::{PathEvent, PathSnapshot};
use anyhow::{anyhow, bail, Context, Result};
use bytes::{Bytes, BytesMut};
use p2p_proto::app::{
    compute_auth_response_hmac, encode_video_frame_datagrams, encode_video_stream_frame_header,
    encode_video_stream_header, read_auth_control_msg, read_clipboard_msg, read_file_frame,
    read_reliable_input, read_stream_kind, read_video_stream_frame_pooled,
    read_video_stream_gop_id, verify_auth_response_hmac, write_auth_control_msg,
    write_clipboard_msg, write_file_frame, write_reliable_input, write_stream_kind, AppDatagram,
    AudioCodec, AuthControlMsg, ClipboardSyncMsg, FileTransferFrame, MouseMoveMode,
    PermissionBits, ReliableInputEvent, StreamKind, VideoCodec, VideoFrameBufPool,
    DEFAULT_VIDEO_CHUNK_PAYLOAD, MAX_FILE_CHUNK_BYTES, STREAM_PRIORITY_AUTH_CONTROL,
    STREAM_PRIORITY_CLIPBOARD, STREAM_PRIORITY_FILE_TRANSFER, STREAM_PRIORITY_INPUT_RELIABLE,
    STREAM_PRIORITY_VIDEO_ACTIVE, STREAM_PRIORITY_VIDEO_STALE, VIDEO_CHUNK_HEADER_LEN,
    VIDEO_FLAG_KEYFRAME, VIDEO_STREAM_ERR_SUPERSEDED, VIDEO_STREAM_ERR_UNAUTHORIZED,
    VIDEO_STREAM_FRAME_HEADER_LEN, VIDEO_STREAM_HEADER_LEN,
};
use p2p_proto::crypto::SessionId;
use parking_lot::Mutex;
use quinn::{RecvStream, SendStream};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc, oneshot, watch, Mutex as AsyncMutex};
use tracing::{debug, warn};

/// Reassembled screen video frame reconstructed from QUIC Datagram chunks or `StreamKind::VideoStream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledVideoFrame {
    pub frame_id: u32,
    pub pts_us: u64,
    pub codec: VideoCodec,
    pub is_keyframe: bool,
    pub payload: Bytes,
    pub chunk_count: u16,
}

/// Minimum threshold before a superseded old-GOP video stream is actively reset (scaled upward with RTT).
const OLD_GOP_STALL_MIN: Duration = Duration::from_millis(250);
const OLD_GOP_STALL_MAX: Duration = Duration::from_secs(3);

/// Live video receive counters for diagnostics (distinguishes stream vs datagram delivery, incomplete drops & stale GOP stops).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VideoRxStatsSnapshot {
    pub frames_completed: u64,
    pub frames_dropped_incomplete: u64,
    pub stream_frames_received: u64,
    pub datagram_frames_received: u64,
    pub stale_gop_streams_stopped: u64,
    pub stale_gop_frames_dropped: u64,
}

#[derive(Default)]
struct VideoRxCounters {
    frames_completed: AtomicU64,
    frames_dropped_incomplete: AtomicU64,
    stream_frames_received: AtomicU64,
    datagram_frames_received: AtomicU64,
    stale_gop_streams_stopped: AtomicU64,
    stale_gop_frames_dropped: AtomicU64,
}

impl VideoRxCounters {
    fn snapshot(&self) -> VideoRxStatsSnapshot {
        VideoRxStatsSnapshot {
            frames_completed: self.frames_completed.load(Ordering::Relaxed),
            frames_dropped_incomplete: self.frames_dropped_incomplete.load(Ordering::Relaxed),
            stream_frames_received: self.stream_frames_received.load(Ordering::Relaxed),
            datagram_frames_received: self.datagram_frames_received.load(Ordering::Relaxed),
            stale_gop_streams_stopped: self.stale_gop_streams_stopped.load(Ordering::Relaxed),
            stale_gop_frames_dropped: self.stale_gop_frames_dropped.load(Ordering::Relaxed),
        }
    }
}

struct ActiveVideoStream {
    stream: SendStream,
    gop_id: u64,
    codec: VideoCodec,
    header_written: bool,
    last_write_duration: Duration,
    hdr_slab: BytesMut,
}

/// Real-time audio packet received over QUIC Datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedAudioFrame {
    pub seq: u32,
    pub pts_us: u64,
    pub codec: AudioCodec,
    pub channels: u8,
    pub sample_rate_khz: u8,
    pub payload: Bytes,
}

/// Low-latency mouse movement update received over QUIC Datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseMoveEvent {
    pub seq: u32,
    pub mode: MouseMoveMode,
    pub display_id: u8,
    pub x: i32,
    pub y: i32,
}

/// Ultra-low-latency remote hardware cursor position update received over QUIC Datagram (Host -> Client).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorStateEvent {
    pub seq: u32,
    pub visible: bool,
    pub x_norm: u16,
    pub y_norm: u16,
    pub shape_id: u32,
}

/// End-to-end QUIC Datagram network probe measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetProbeResult {
    pub probe_id: u32,
    pub rtt: Duration,
    pub payload_bytes: usize,
    pub peer_rx_ts_us: u64,
}

/// Summary of a completed & SHA-256 verified file transfer over `StreamKind::FileTransfer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransferSummary {
    pub transfer_id: u64,
    pub file_name: String,
    pub total_bytes: u64,
    pub sha256: [u8; 32],
}

/// In-memory file received and verified over `StreamKind::FileTransfer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedFileBytes {
    pub summary: FileTransferSummary,
    pub data: Bytes,
}

/// Incoming file transfer offer waiting for accept/reject on a dedicated QUIC Stream.
pub struct IncomingFileTransfer {
    pub transfer_id: u64,
    pub file_name: String,
    pub total_size: u64,
    pub expected_sha256: [u8; 32],
    send: SendStream,
    recv: RecvStream,
}

impl IncomingFileTransfer {
    /// Returns a path-traversal-safe basename for saving this incoming file inside a download directory.
    pub fn safe_file_name(&self) -> Option<String> {
        let trimmed = self.file_name.trim();
        let last_seg = trimmed.rsplit(['/', '\\']).next()?;
        if last_seg.is_empty() || last_seg == "." || last_seg == ".." {
            return None;
        }
        Some(last_seg.to_string())
    }

    /// Accepts the transfer from byte offset 0 and collects the verified bytes in memory.
    pub async fn accept_to_bytes(mut self) -> Result<ReceivedFileBytes> {
        write_file_frame(
            &mut self.send,
            &FileTransferFrame::Accept {
                transfer_id: self.transfer_id,
                start_offset: 0,
            },
        )
        .await?;

        let mut buf = Vec::with_capacity((self.total_size as usize).min(16 * 1024 * 1024));
        let mut hasher = Sha256::new();

        loop {
            match read_file_frame(&mut self.recv).await? {
                FileTransferFrame::Chunk { offset, data } => {
                    if offset != buf.len() as u64 {
                        let msg = format!(
                            "unexpected chunk offset: got {offset}, expected {}",
                            buf.len()
                        );
                        let _ = write_file_frame(
                            &mut self.send,
                            &FileTransferFrame::Verified {
                                transfer_id: self.transfer_id,
                                ok: false,
                                message: msg.clone(),
                            },
                        )
                        .await;
                        bail!("{msg}");
                    }
                    hasher.update(&data);
                    buf.extend_from_slice(&data);
                }
                FileTransferFrame::Complete {
                    transfer_id,
                    total_bytes,
                    sha256,
                } => {
                    if transfer_id != self.transfer_id {
                        bail!("mismatched transfer_id in Complete frame");
                    }
                    let actual_digest: [u8; 32] = hasher.finalize().into();
                    let ok = buf.len() as u64 == total_bytes
                        && buf.len() as u64 == self.total_size
                        && actual_digest == sha256
                        && actual_digest == self.expected_sha256;
                    let msg = if ok {
                        "sha256 verified".to_string()
                    } else {
                        "size or sha256 mismatch".to_string()
                    };
                    write_file_frame(
                        &mut self.send,
                        &FileTransferFrame::Verified {
                            transfer_id: self.transfer_id,
                            ok,
                            message: msg.clone(),
                        },
                    )
                    .await?;
                    let _ = self.send.finish();
                    if !ok {
                        bail!("file transfer verification failed: {msg}");
                    }
                    return Ok(ReceivedFileBytes {
                        summary: FileTransferSummary {
                            transfer_id: self.transfer_id,
                            file_name: self.file_name,
                            total_bytes,
                            sha256: actual_digest,
                        },
                        data: Bytes::from(buf),
                    });
                }
                other => bail!("unexpected frame during file receive: {other:?}"),
            }
        }
    }

    /// Accepts the transfer (supporting resume from `start_offset`) and streams directly to `dest_path`.
    pub async fn accept_to_path(
        mut self,
        dest_path: &Path,
        start_offset: u64,
    ) -> Result<FileTransferSummary> {
        let mut file = if start_offset > 0 && dest_path.exists() {
            let mut f = tokio::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(dest_path)
                .await?;
            f.seek(std::io::SeekFrom::Start(0)).await?;
            f
        } else {
            if let Some(parent) = dest_path.parent() {
                if !parent.as_os_str().is_empty() {
                    tokio::fs::create_dir_all(parent).await?;
                }
            }
            tokio::fs::File::create(dest_path).await?
        };

        let target_offset = start_offset.min(self.total_size);
        let mut hasher = Sha256::new();
        let mut received = 0u64;
        if target_offset > 0 && dest_path.exists() {
            let mut existing = vec![0u8; 64 * 1024];
            let mut remaining = target_offset;
            while remaining > 0 {
                let to_read = (remaining as usize).min(existing.len());
                let n = file.read(&mut existing[..to_read]).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&existing[..n]);
                received += n as u64;
                remaining -= n as u64;
            }
            file.set_len(received).await?;
            file.seek(std::io::SeekFrom::Start(received)).await?;
        }

        write_file_frame(
            &mut self.send,
            &FileTransferFrame::Accept {
                transfer_id: self.transfer_id,
                start_offset: received,
            },
        )
        .await?;

        loop {
            match read_file_frame(&mut self.recv).await? {
                FileTransferFrame::Chunk { offset, data } => {
                    if offset != received {
                        let msg = format!(
                            "unexpected chunk offset: got {offset}, expected {received}"
                        );
                        let _ = write_file_frame(
                            &mut self.send,
                            &FileTransferFrame::Verified {
                                transfer_id: self.transfer_id,
                                ok: false,
                                message: msg.clone(),
                            },
                        )
                        .await;
                        bail!("{msg}");
                    }
                    file.write_all(&data).await?;
                    hasher.update(&data);
                    received += data.len() as u64;
                }
                FileTransferFrame::Complete {
                    transfer_id,
                    total_bytes,
                    sha256,
                } => {
                    if transfer_id != self.transfer_id {
                        bail!("mismatched transfer_id in Complete frame");
                    }
                    file.flush().await?;
                    let actual_digest: [u8; 32] = hasher.finalize().into();
                    let ok = received == total_bytes
                        && received == self.total_size
                        && actual_digest == sha256
                        && actual_digest == self.expected_sha256;
                    let msg = if ok {
                        "sha256 verified".to_string()
                    } else {
                        "size or sha256 mismatch".to_string()
                    };
                    write_file_frame(
                        &mut self.send,
                        &FileTransferFrame::Verified {
                            transfer_id: self.transfer_id,
                            ok,
                            message: msg.clone(),
                        },
                    )
                    .await?;
                    let _ = self.send.finish();
                    if !ok {
                        bail!("file transfer verification failed: {msg}");
                    }
                    return Ok(FileTransferSummary {
                        transfer_id: self.transfer_id,
                        file_name: self.file_name,
                        total_bytes,
                        sha256: actual_digest,
                    });
                }
                other => bail!("unexpected frame during file receive: {other:?}"),
            }
        }
    }

    /// Rejects the incoming file transfer with a human-readable reason.
    pub async fn reject(mut self, reason: impl Into<String>) -> Result<()> {
        write_file_frame(
            &mut self.send,
            &FileTransferFrame::Reject {
                transfer_id: self.transfer_id,
                reason: reason.into(),
            },
        )
        .await?;
        let _ = self.send.finish();
        Ok(())
    }
}

/// Low-latency bounded video frame reassembler for QUIC Datagram chunks.
/// Never blocks newer frames when an older frame loses a datagram.
pub struct VideoFrameAssembler {
    in_flight: BTreeMap<u32, PartialFrame>,
    last_completed_frame: Option<u32>,
    max_in_flight: usize,
    max_age: Duration,
}

struct PartialFrame {
    pts_us: u64,
    codec: VideoCodec,
    flags: u8,
    chunk_count: u16,
    chunks: Vec<Option<Bytes>>,
    received: usize,
    created_at: Instant,
}

impl Default for VideoFrameAssembler {
    fn default() -> Self {
        Self::new(6, Duration::from_millis(500))
    }
}

impl VideoFrameAssembler {
    pub fn new(max_in_flight: usize, max_age: Duration) -> Self {
        Self {
            in_flight: BTreeMap::new(),
            last_completed_frame: None,
            max_in_flight: max_in_flight.max(1),
            max_age,
        }
    }

    pub fn push_chunk(
        &mut self,
        frame_id: u32,
        pts_us: u64,
        codec: VideoCodec,
        flags: u8,
        chunk_idx: u16,
        chunk_count: u16,
        payload: Bytes,
    ) -> Option<ReassembledVideoFrame> {
        self.push_chunk_with_drops(frame_id, pts_us, codec, flags, chunk_idx, chunk_count, payload)
            .0
    }

    /// Pushes one chunk and returns `(completed_frame, dropped_incomplete_frame_count)`.
    pub fn push_chunk_with_drops(
        &mut self,
        frame_id: u32,
        pts_us: u64,
        codec: VideoCodec,
        flags: u8,
        chunk_idx: u16,
        chunk_count: u16,
        payload: Bytes,
    ) -> (Option<ReassembledVideoFrame>, u64) {
        if chunk_count == 0 || chunk_idx >= chunk_count {
            return (None, 0);
        }
        // Discard frames older than the latest already completed frame (avoid jitter/backtracking).
        if let Some(last) = self.last_completed_frame {
            if frame_id <= last {
                return (None, 0);
            }
        }

        let mut dropped = 0u64;
        let now = Instant::now();
        let before_age = self.in_flight.len();
        self.in_flight
            .retain(|_, f| now.duration_since(f.created_at) <= self.max_age);
        dropped += before_age.saturating_sub(self.in_flight.len()) as u64;

        if chunk_count == 1 {
            self.last_completed_frame = Some(frame_id);
            let before = self.in_flight.len();
            self.in_flight.retain(|&id, _| id > frame_id);
            dropped += before.saturating_sub(self.in_flight.len()) as u64;
            return (
                Some(ReassembledVideoFrame {
                    frame_id,
                    pts_us,
                    codec,
                    is_keyframe: (flags & VIDEO_FLAG_KEYFRAME) != 0,
                    payload,
                    chunk_count: 1,
                }),
                dropped,
            );
        }

        let entry = self.in_flight.entry(frame_id).or_insert_with(|| PartialFrame {
            pts_us,
            codec,
            flags,
            chunk_count,
            chunks: vec![None; chunk_count as usize],
            received: 0,
            created_at: now,
        });

        if entry.chunk_count != chunk_count {
            return (None, dropped);
        }
        let idx = chunk_idx as usize;
        if entry.chunks[idx].is_none() {
            entry.chunks[idx] = Some(payload);
            entry.received += 1;
        }

        if entry.received == entry.chunk_count as usize {
            let done = self.in_flight.remove(&frame_id).unwrap();
            self.last_completed_frame = Some(frame_id);
            let before = self.in_flight.len();
            self.in_flight.retain(|&id, _| id > frame_id);
            dropped += before.saturating_sub(self.in_flight.len()) as u64;
            let total_len: usize = done
                .chunks
                .iter()
                .map(|c| c.as_ref().map(|b| b.len()).unwrap_or(0))
                .sum();
            let mut merged = Vec::with_capacity(total_len);
            for chunk in done.chunks.into_iter().flatten() {
                merged.extend_from_slice(&chunk);
            }
            return (
                Some(ReassembledVideoFrame {
                    frame_id,
                    pts_us: done.pts_us,
                    codec: done.codec,
                    is_keyframe: (done.flags & VIDEO_FLAG_KEYFRAME) != 0,
                    payload: Bytes::from(merged),
                    chunk_count: done.chunk_count,
                }),
                dropped,
            );
        }

        while self.in_flight.len() > self.max_in_flight {
            if let Some((&oldest, _)) = self.in_flight.iter().next() {
                self.in_flight.remove(&oldest);
                dropped += 1;
            } else {
                break;
            }
        }
        (None, dropped)
    }
}

/// Receivers for all 8 QUIC application channels (4 unreliable Datagram + 4 reliable Stream).
pub struct RemoteChannels {
    /// QUIC Datagram: reassembled screen video frames.
    pub video_rx: mpsc::Receiver<ReassembledVideoFrame>,
    /// QUIC Datagram: real-time audio packets.
    pub audio_rx: mpsc::Receiver<ReceivedAudioFrame>,
    /// QUIC Datagram: latest ordered low-latency mouse pointer moves (Client -> Host).
    pub mouse_move_rx: mpsc::Receiver<MouseMoveEvent>,
    /// QUIC Datagram: latest ordered hardware cursor position updates (Host -> Client).
    pub cursor_rx: mpsc::Receiver<CursorStateEvent>,
    /// QUIC Stream (AuthControl): post-auth remote-control instructions.
    pub control_rx: mpsc::Receiver<AuthControlMsg>,
    /// QUIC Stream (InputReliable): reliable keyboard, mouse button, and wheel events.
    pub input_rx: mpsc::Receiver<ReliableInputEvent>,
    /// QUIC Stream (ClipboardSync): SHA-256 verified clipboard sync messages.
    pub clipboard_rx: mpsc::Receiver<ClipboardSyncMsg>,
    /// QUIC Stream (FileTransfer): dedicated stream per incoming file offer.
    pub incoming_files_rx: mpsc::Receiver<IncomingFileTransfer>,
}

/// High-level authenticated TLS 1.3 + QUIC remote-control session managing all
/// Datagram (video/audio/mouse-move/net-probe) and Stream (auth-ctrl/input/clipboard/file) channels.
pub struct RemoteSession {
    inner: Arc<P2pSession>,
    granted_permissions: PermissionBits,
    remote_client_name: Option<String>,
    control_tx: Arc<AsyncMutex<SendStream>>,
    video_stream_tx: Arc<AsyncMutex<Option<ActiveVideoStream>>>,
    input_tx: Arc<AsyncMutex<Option<SendStream>>>,
    clipboard_tx: Arc<AsyncMutex<Option<SendStream>>>,
    pending_net_probes: Arc<Mutex<HashMap<u32, oneshot::Sender<(Instant, u64)>>>>,
    video_rx_counters: Arc<VideoRxCounters>,
    active_rx_gop_id: Arc<AtomicU64>,
    next_video_gop_id: AtomicU64,
    next_probe_id: AtomicU32,
    next_transfer_id: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
}

impl RemoteSession {
    /// Client (Initiator) side: opens `StreamKind::AuthControl`, completes HMAC-SHA256
    /// challenge-response authentication over TLS 1.3 QUIC, and starts all channel dispatchers.
    pub async fn connect_client(
        session: P2pSession,
        client_name: impl Into<String>,
        access_secret: &str,
        requested_permissions: PermissionBits,
    ) -> Result<(Self, RemoteChannels)> {
        let client_name = client_name.into();
        let (mut ctrl_send, mut ctrl_recv) = session.open_bi().await?;
        let _ = ctrl_send.set_priority(STREAM_PRIORITY_AUTH_CONTROL);
        write_stream_kind(&mut ctrl_send, StreamKind::AuthControl).await?;

        let challenge = read_auth_control_msg(&mut ctrl_recv)
            .await
            .context("read AuthChallenge")?;
        let nonce_bytes: [u8; 32] = match challenge {
            AuthControlMsg::AuthChallenge { nonce_hex, .. } => {
                let raw = hex::decode(&nonce_hex).context("decode challenge nonce hex")?;
                raw.try_into()
                    .map_err(|_| anyhow!("invalid challenge nonce length"))?
            }
            other => bail!("expected AuthChallenge, got {other:?}"),
        };

        let auth_hmac_hex =
            compute_auth_response_hmac(access_secret, &session.session_id(), &nonce_bytes);
        write_auth_control_msg(
            &mut ctrl_send,
            &AuthControlMsg::AuthResponse {
                client_name: client_name.clone(),
                auth_hmac_hex,
                requested_permissions,
            },
        )
        .await?;

        let result = read_auth_control_msg(&mut ctrl_recv)
            .await
            .context("read AuthResult")?;
        let granted_permissions = match result {
            AuthControlMsg::AuthResult {
                accepted: true,
                granted_permissions,
                ..
            } => granted_permissions,
            AuthControlMsg::AuthResult {
                accepted: false,
                reason,
                ..
            } => {
                let _ = ctrl_recv.stop(0u32.into());
                let _ = ctrl_send.finish();
                session.connection().close(0x01u32.into(), b"auth rejected");
                bail!(
                    "remote host rejected authorization: {}",
                    reason.unwrap_or_else(|| "unauthorized".into())
                );
            }
            other => bail!("expected AuthResult, got {other:?}"),
        };

        Ok(Self::spawn_dispatchers(
            Arc::new(session),
            granted_permissions,
            Some(client_name),
            ctrl_send,
            ctrl_recv,
        ))
    }

    /// Host (Responder) side: accepts `StreamKind::AuthControl`, challenges the client with
    /// a 32-byte random nonce, verifies HMAC-SHA256, negotiates permissions, and starts all dispatchers.
    pub async fn accept_host(
        session: P2pSession,
        access_secret: &str,
        allowed_permissions: PermissionBits,
    ) -> Result<(Self, RemoteChannels)> {
        let (mut ctrl_send, mut ctrl_recv) = session.accept_bi().await?;
        let _ = ctrl_send.set_priority(STREAM_PRIORITY_AUTH_CONTROL);
        let kind = read_stream_kind(&mut ctrl_recv).await?;
        if kind != StreamKind::AuthControl {
            bail!("first stream from client must be AuthControl, got {kind:?}");
        }

        let mut nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        write_auth_control_msg(
            &mut ctrl_send,
            &AuthControlMsg::AuthChallenge {
                nonce_hex: hex::encode(nonce),
                required_permissions: allowed_permissions,
            },
        )
        .await?;

        let resp = read_auth_control_msg(&mut ctrl_recv)
            .await
            .context("read AuthResponse")?;
        let (client_name, auth_hmac_hex, requested_permissions) = match resp {
            AuthControlMsg::AuthResponse {
                client_name,
                auth_hmac_hex,
                requested_permissions,
            } => (client_name, auth_hmac_hex, requested_permissions),
            other => bail!("expected AuthResponse, got {other:?}"),
        };

        let valid = verify_auth_response_hmac(
            access_secret,
            &session.session_id(),
            &nonce,
            &auth_hmac_hex,
        );
        if !valid {
            let _ = write_auth_control_msg(
                &mut ctrl_send,
                &AuthControlMsg::AuthResult {
                    accepted: false,
                    granted_permissions: PermissionBits(0),
                    reason: Some("invalid access secret".into()),
                },
            )
            .await;
            let _ = ctrl_send.finish();
            // Wait briefly so QUIC flushes AuthResult + FIN before session teardown unregisters path routing.
            let _ = tokio::time::timeout(Duration::from_millis(500), ctrl_send.stopped()).await;
            session.connection().close(0x01u32.into(), b"unauthorized");
            tokio::time::sleep(Duration::from_millis(20)).await;
            bail!("client '{client_name}' failed HMAC authorization");
        }

        let granted = PermissionBits(allowed_permissions.0 & requested_permissions.0);
        write_auth_control_msg(
            &mut ctrl_send,
            &AuthControlMsg::AuthResult {
                accepted: true,
                granted_permissions: granted,
                reason: None,
            },
        )
        .await?;

        Ok(Self::spawn_dispatchers(
            Arc::new(session),
            granted,
            Some(client_name),
            ctrl_send,
            ctrl_recv,
        ))
    }

    fn spawn_dispatchers(
        inner: Arc<P2pSession>,
        granted_permissions: PermissionBits,
        remote_client_name: Option<String>,
        ctrl_send: SendStream,
        mut ctrl_recv: RecvStream,
    ) -> (Self, RemoteChannels) {
        let (video_tx, video_rx) = mpsc::channel(32);
        let (audio_tx, audio_rx) = mpsc::channel(64);
        let (mouse_tx, mouse_move_rx) = mpsc::channel(128);
        let (cursor_tx, cursor_rx) = mpsc::channel(128);
        let (control_tx_ch, control_rx) = mpsc::channel(64);
        let (input_tx_ch, input_rx) = mpsc::channel(256);
        let (clipboard_tx_ch, clipboard_rx) = mpsc::channel(32);
        let (file_tx_ch, incoming_files_rx) = mpsc::channel(16);

        let control_tx_shared = Arc::new(AsyncMutex::new(ctrl_send));
        let video_rx_counters = Arc::new(VideoRxCounters::default());
        let pending_net_probes: Arc<Mutex<HashMap<u32, oneshot::Sender<(Instant, u64)>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // 1. AuthControl persistent stream reader
        {
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        res = read_auth_control_msg(&mut ctrl_recv) => {
                            match res {
                                Ok(msg) => {
                                    if control_tx_ch.send(msg).await.is_err() {
                                        break;
                                    }
                                }
                                Err(err) => {
                                    debug!(%err, "AuthControl stream closed");
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }

        // 2. QUIC Datagram demuxer (Video / Audio / MouseMove / NetProbe)
        {
            let sess = Arc::clone(&inner);
            let probes = Arc::clone(&pending_net_probes);
            let video_tx_dg = video_tx.clone();
            let vid_counters_dg = Arc::clone(&video_rx_counters);
            let ctrl_pli = Arc::clone(&control_tx_shared);
            let mut shut = shutdown_rx.clone();
            let perms = granted_permissions;
            tokio::spawn(async move {
                let mut assembler = VideoFrameAssembler::default();
                let mut last_mouse_seq: Option<u32> = None;
                let mut last_cursor_seq: Option<u32> = None;
                let mut last_pli_sent: Option<Instant> = None;

                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        res = sess.read_datagram() => {
                            let Ok(raw) = res else { break; };
                            let Ok(dg) = AppDatagram::decode(raw) else {
                                warn!("dropped malformed AppDatagram");
                                continue;
                            };
                            match dg {
                                AppDatagram::VideoChunk {
                                    frame_id,
                                    pts_us,
                                    codec,
                                    flags,
                                    chunk_idx,
                                    chunk_count,
                                    payload,
                                } => {
                                    if !perms.contains(PermissionBits::VIEW_SCREEN) {
                                        debug!("dropped VideoChunk datagram: missing VIEW_SCREEN permission");
                                        continue;
                                    }
                                    let (completed, dropped) = assembler.push_chunk_with_drops(
                                        frame_id,
                                        pts_us,
                                        codec,
                                        flags,
                                        chunk_idx,
                                        chunk_count,
                                        payload,
                                    );
                                    if dropped > 0 {
                                        vid_counters_dg
                                            .frames_dropped_incomplete
                                            .fetch_add(dropped, Ordering::Relaxed);
                                        // Automatic PLI (RequestKeyframe) for inter-frame codecs when a datagram frame is lost.
                                        if codec == VideoCodec::H264 {
                                            let should_pli = last_pli_sent
                                                .map(|t| t.elapsed() >= Duration::from_millis(500))
                                                .unwrap_or(true);
                                            if should_pli {
                                                last_pli_sent = Some(Instant::now());
                                                let c = Arc::clone(&ctrl_pli);
                                                tokio::spawn(async move {
                                                    let mut g = c.lock().await;
                                                    let _ = write_auth_control_msg(
                                                        &mut *g,
                                                        &AuthControlMsg::RequestKeyframe,
                                                    )
                                                    .await;
                                                });
                                            }
                                        }
                                    }
                                    if let Some(frame) = completed {
                                        vid_counters_dg
                                            .frames_completed
                                            .fetch_add(1, Ordering::Relaxed);
                                        vid_counters_dg
                                            .datagram_frames_received
                                            .fetch_add(1, Ordering::Relaxed);
                                        let _ = video_tx_dg.try_send(frame);
                                    }
                                }
                                AppDatagram::AudioFrame {
                                    seq,
                                    pts_us,
                                    codec,
                                    channels,
                                    sample_rate_khz,
                                    payload,
                                } => {
                                    if !perms.contains(PermissionBits::AUDIO) {
                                        debug!("dropped AudioFrame datagram: missing AUDIO permission");
                                        continue;
                                    }
                                    let _ = audio_tx.try_send(ReceivedAudioFrame {
                                        seq,
                                        pts_us,
                                        codec,
                                        channels,
                                        sample_rate_khz,
                                        payload,
                                    });
                                }
                                AppDatagram::MouseMove {
                                    seq,
                                    mode,
                                    display_id,
                                    x,
                                    y,
                                } => {
                                    if !perms.contains(PermissionBits::INPUT_CONTROL) {
                                        debug!("dropped MouseMove datagram: missing INPUT_CONTROL permission");
                                        continue;
                                    }
                                    let accept = match last_mouse_seq {
                                        None => true,
                                        Some(prev) => seq.wrapping_sub(prev) < (u32::MAX / 2) && seq != prev,
                                    };
                                    if accept {
                                        last_mouse_seq = Some(seq);
                                        let _ = mouse_tx.try_send(MouseMoveEvent {
                                            seq,
                                            mode,
                                            display_id,
                                            x,
                                            y,
                                        });
                                    }
                                }
                                AppDatagram::NetProbe {
                                    probe_id,
                                    is_ack,
                                    send_ts_us,
                                    peer_rx_ts_us,
                                    ..
                                } => {
                                    if is_ack {
                                        let now = Instant::now();
                                        if let Some(tx) = probes.lock().remove(&probe_id) {
                                            let _ = tx.send((now, peer_rx_ts_us));
                                        }
                                    } else {
                                        let ack = AppDatagram::NetProbe {
                                            probe_id,
                                            is_ack: true,
                                            send_ts_us,
                                            peer_rx_ts_us: now_unix_us(),
                                            padding_len: 0,
                                        };
                                        let _ = sess.send_datagram(ack.encode());
                                    }
                                }
                                AppDatagram::CursorState {
                                    seq,
                                    visible,
                                    x_norm,
                                    y_norm,
                                    shape_id,
                                } => {
                                    if !perms.contains(PermissionBits::VIEW_SCREEN) {
                                        continue;
                                    }
                                    let accept = match last_cursor_seq {
                                        None => true,
                                        Some(prev) => seq.wrapping_sub(prev) < 0x8000_0000 && seq != prev,
                                    };
                                    if accept {
                                        last_cursor_seq = Some(seq);
                                        let _ = cursor_tx.try_send(CursorStateEvent {
                                            seq,
                                            visible,
                                            x_norm,
                                            y_norm,
                                            shape_id,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        let active_rx_gop_id = Arc::new(AtomicU64::new(0));
        let gop_gate = Arc::new(Mutex::new(0u64));
        let (gop_watch_tx, gop_watch_rx) = watch::channel(0u64);
        let video_buf_pool = VideoFrameBufPool::default();

        // 3a. QUIC Bidirectional Stream acceptor (InputReliable / ClipboardSync / FileTransfer)
        {
            let sess = Arc::clone(&inner);
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        res = sess.accept_bi() => {
                            let Ok((send, mut recv)) = res else { break; };
                            let input_ch = input_tx_ch.clone();
                            let clip_ch = clipboard_tx_ch.clone();
                            let file_ch = file_tx_ch.clone();
                            let perms = granted_permissions;

                            tokio::spawn(async move {
                                let Ok(kind) = read_stream_kind(&mut recv).await else {
                                    return;
                                };
                                match kind {
                                    StreamKind::InputReliable => {
                                        if !perms.contains(PermissionBits::INPUT_CONTROL) {
                                            warn!("rejected InputReliable stream: missing INPUT_CONTROL permission");
                                            let mut s = send;
                                            let _ = s.reset(0x02u32.into());
                                            let _ = recv.stop(0x02u32.into());
                                            return;
                                        }
                                        while let Ok(evt) = read_reliable_input(&mut recv).await {
                                            if input_ch.send(evt).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    StreamKind::ClipboardSync => {
                                        if !perms.contains(PermissionBits::CLIPBOARD) {
                                            warn!("rejected ClipboardSync stream: missing CLIPBOARD permission");
                                            let mut s = send;
                                            let _ = s.reset(0x02u32.into());
                                            let _ = recv.stop(0x02u32.into());
                                            return;
                                        }
                                        while let Ok(msg) = read_clipboard_msg(&mut recv).await {
                                            if !msg.verify_digest() {
                                                warn!(rev = msg.revision, "dropped clipboard message with invalid SHA-256");
                                                continue;
                                            }
                                            if clip_ch.send(msg).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    StreamKind::FileTransfer => {
                                        let _ = send.set_priority(STREAM_PRIORITY_FILE_TRANSFER);
                                        if !perms.contains(PermissionBits::FILE_TRANSFER) {
                                            let mut s = send;
                                            let _ = write_file_frame(
                                                &mut s,
                                                &FileTransferFrame::Reject {
                                                    transfer_id: 0,
                                                    reason: "missing FILE_TRANSFER permission".into(),
                                                },
                                            )
                                            .await;
                                            let _ = s.finish();
                                            return;
                                        }
                                        match read_file_frame(&mut recv).await {
                                            Ok(FileTransferFrame::Offer {
                                                transfer_id,
                                                file_name,
                                                total_size,
                                                sha256,
                                            }) => {
                                                let incoming = IncomingFileTransfer {
                                                    transfer_id,
                                                    file_name,
                                                    total_size,
                                                    expected_sha256: sha256,
                                                    send,
                                                    recv,
                                                };
                                                let _ = file_ch.send(incoming).await;
                                            }
                                            Ok(other) => {
                                                warn!(?other, "expected FileTransferFrame::Offer as first frame");
                                            }
                                            Err(err) => {
                                                debug!(%err, "FileTransfer stream read failed");
                                            }
                                        }
                                    }
                                    StreamKind::VideoStream => {
                                        warn!("rejected unexpected bidirectional VideoStream (expected uni-stream)");
                                        let mut s = send;
                                        let _ = s.reset(VIDEO_STREAM_ERR_UNAUTHORIZED.into());
                                        let _ = recv.stop(VIDEO_STREAM_ERR_UNAUTHORIZED.into());
                                    }
                                    StreamKind::AuthControl => {
                                        debug!("ignoring duplicate AuthControl stream");
                                    }
                                }
                            });
                        }
                    }
                }
            });
        }

        // 3b. QUIC Unidirectional Stream acceptor (per-GOP VideoStream with epoch fence + pooled BytesMut)
        {
            let sess = Arc::clone(&inner);
            let video_tx_stream = video_tx;
            let vid_counters_stream = Arc::clone(&video_rx_counters);
            let active_gop_shared = Arc::clone(&active_rx_gop_id);
            let gop_gate_shared = Arc::clone(&gop_gate);
            let gop_watch_tx_shared = gop_watch_tx;
            let gop_watch_rx_shared = gop_watch_rx;
            let buf_pool = video_buf_pool;
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        res = sess.accept_uni() => {
                            let Ok(mut recv) = res else { break; };
                            let vid_ch = video_tx_stream.clone();
                            let vid_cnt = Arc::clone(&vid_counters_stream);
                            let active_gop = Arc::clone(&active_gop_shared);
                            let gop_gate = Arc::clone(&gop_gate_shared);
                            let gop_tx = gop_watch_tx_shared.clone();
                            let mut gop_watch = gop_watch_rx_shared.clone();
                            let mut shut_stream = shut.clone();
                            let pool = buf_pool.clone();
                            let perms = granted_permissions;

                            tokio::spawn(async move {
                                let Ok(kind) = read_stream_kind(&mut recv).await else {
                                    return;
                                };
                                if kind != StreamKind::VideoStream {
                                    debug!(?kind, "ignoring unsupported uni-stream kind");
                                    let _ = recv.stop(VIDEO_STREAM_ERR_UNAUTHORIZED.into());
                                    return;
                                }
                                if !perms.contains(PermissionBits::VIEW_SCREEN) {
                                    warn!("rejected VideoStream uni-stream: missing VIEW_SCREEN permission");
                                    let _ = recv.stop(VIDEO_STREAM_ERR_UNAUTHORIZED.into());
                                    return;
                                }
                                let Ok(my_gop_id) = read_video_stream_gop_id(&mut recv).await else {
                                    return;
                                };

                                // Fast epoch check before checking out a buffer or reading any frame.
                                let cur_active = active_gop.load(Ordering::Acquire).max(*gop_watch.borrow_and_update());
                                if my_gop_id < cur_active {
                                    let _ = recv.stop(VIDEO_STREAM_ERR_SUPERSEDED.into());
                                    vid_cnt.stale_gop_streams_stopped.fetch_add(1, Ordering::Relaxed);
                                    return;
                                }

                                let mut slab = pool.checkout();
                                loop {
                                    let vf = tokio::select! {
                                        biased;
                                        _ = wait_for_shutdown(&mut shut_stream) => {
                                            break;
                                        }
                                        superseded = wait_for_newer_gop(&mut gop_watch, my_gop_id) => {
                                            if superseded {
                                                let _ = recv.stop(VIDEO_STREAM_ERR_SUPERSEDED.into());
                                                vid_cnt.stale_gop_streams_stopped.fetch_add(1, Ordering::Relaxed);
                                            }
                                            break;
                                        }
                                        res = read_video_stream_frame_pooled(&mut recv, &mut slab) => {
                                            match res {
                                                Ok(vf) => vf,
                                                Err(_) => break,
                                            }
                                        }
                                    };

                                    if my_gop_id < active_gop.load(Ordering::Acquire) {
                                        let _ = recv.stop(VIDEO_STREAM_ERR_SUPERSEDED.into());
                                        vid_cnt.stale_gop_streams_stopped.fetch_add(1, Ordering::Relaxed);
                                        vid_cnt.stale_gop_frames_dropped.fetch_add(1, Ordering::Relaxed);
                                        break;
                                    }

                                    let permit = tokio::select! {
                                        biased;
                                        _ = wait_for_shutdown(&mut shut_stream) => {
                                            break;
                                        }
                                        superseded = wait_for_newer_gop(&mut gop_watch, my_gop_id) => {
                                            if superseded {
                                                let _ = recv.stop(VIDEO_STREAM_ERR_SUPERSEDED.into());
                                                vid_cnt.stale_gop_streams_stopped.fetch_add(1, Ordering::Relaxed);
                                                vid_cnt.stale_gop_frames_dropped.fetch_add(1, Ordering::Relaxed);
                                            }
                                            break;
                                        }
                                        res = vid_ch.reserve() => {
                                            match res {
                                                Ok(p) => p,
                                                Err(_) => break,
                                            }
                                        }
                                    };

                                    // Atomic epoch fence + FIFO commit: strictly forbids any stale-GOP
                                    // frame from entering video_rx after a newer GOP's IDR.
                                    let superseded = {
                                        let mut gate = gop_gate.lock();
                                        if my_gop_id < *gate {
                                            true
                                        } else {
                                            if (vf.is_keyframe || vf.codec != VideoCodec::H264) && my_gop_id > *gate {
                                                *gate = my_gop_id;
                                                active_gop.store(my_gop_id, Ordering::Release);
                                                let _ = gop_tx.send(my_gop_id);
                                            }
                                            vid_cnt.frames_completed.fetch_add(1, Ordering::Relaxed);
                                            vid_cnt.stream_frames_received.fetch_add(1, Ordering::Relaxed);
                                            permit.send(ReassembledVideoFrame {
                                                frame_id: vf.frame_id,
                                                pts_us: vf.pts_us,
                                                codec: vf.codec,
                                                is_keyframe: vf.is_keyframe,
                                                payload: vf.payload,
                                                chunk_count: 1,
                                            });
                                            false
                                        }
                                    };

                                    if superseded {
                                        let _ = recv.stop(VIDEO_STREAM_ERR_SUPERSEDED.into());
                                        vid_cnt.stale_gop_streams_stopped.fetch_add(1, Ordering::Relaxed);
                                        vid_cnt.stale_gop_frames_dropped.fetch_add(1, Ordering::Relaxed);
                                        break;
                                    }
                                }
                            });
                        }
                    }
                }
            });
        }

        // 4. Anti-amplification migration unblocker (Client side):
        // When P0..P5 switches paths on a mostly unidirectional Host->Client video session,
        // the Host (QUIC Server) migrates to a fresh virtual IP with total_recvd = 0 and is
        // anti-amplification blocked until the Client sends packets on the new path. Firing
        // lightweight padded NetProbe datagrams (0ms, 30ms, 150ms) immediately supplies >1200B
        // credit so Quinn Server sends PATH_CHALLENGE and validates the new path in 1 RTT!
        if inner.connection().side() == quinn::Side::Client {
            let sess = Arc::clone(&inner);
            let mut path_rx = inner.subscribe_path_events();
            let mut shut = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut kick_id: u32 = 0x8000_0001;
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() { break; }
                        }
                        evt = path_rx.recv() => {
                            let Ok(evt) = evt else { break; };
                            if let PathEvent::Switched { from: Some(_), .. } = evt {
                                let s = Arc::clone(&sess);
                                let mut shut_k = shut.clone();
                                let base_id = kick_id;
                                kick_id = kick_id.wrapping_add(4);
                                tokio::spawn(async move {
                                    let rtt_ms = (s.connection().rtt().as_millis() as u64).clamp(20, 400);
                                    // Cumulative delays: 0ms, +30ms, +(rtt/2+30)ms, +(rtt/2+40)ms
                                    let waits_ms = [0u64, 30, rtt_ms / 2 + 30, rtt_ms / 2 + 40];
                                    for (idx, wait_ms) in waits_ms.into_iter().enumerate() {
                                        if wait_ms > 0 {
                                            tokio::select! {
                                                _ = shut_k.wait_for(|v| *v) => return,
                                                _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                                            }
                                        }
                                        if *shut_k.borrow() || s.connection().close_reason().is_some() {
                                            return;
                                        }
                                        // 420B padding -> ~444B packet -> 3x anti-amplification = 1332B >= 1200B MTU!
                                        let dg = AppDatagram::NetProbe {
                                            probe_id: base_id.wrapping_add(idx as u32),
                                            is_ack: false,
                                            send_ts_us: now_unix_us(),
                                            peer_rx_ts_us: 0,
                                            padding_len: 420,
                                        };
                                        let _ = s.send_datagram(dg.encode());
                                    }
                                });
                            }
                        }
                    }
                }
            });
        }

        let remote = Self {
            inner,
            granted_permissions,
            remote_client_name,
            control_tx: control_tx_shared,
            video_stream_tx: Arc::new(AsyncMutex::new(None)),
            input_tx: Arc::new(AsyncMutex::new(None)),
            clipboard_tx: Arc::new(AsyncMutex::new(None)),
            pending_net_probes,
            video_rx_counters,
            active_rx_gop_id,
            next_video_gop_id: AtomicU64::new(1),
            next_probe_id: AtomicU32::new(1),
            next_transfer_id: AtomicU64::new(1),
            shutdown_tx,
        };

        let channels = RemoteChannels {
            video_rx,
            audio_rx,
            mouse_move_rx,
            cursor_rx,
            control_rx,
            input_rx,
            clipboard_rx,
            incoming_files_rx,
        };

        (remote, channels)
    }

    pub fn session(&self) -> &P2pSession {
        &self.inner
    }

    pub fn session_id(&self) -> SessionId {
        self.inner.session_id()
    }

    pub fn peer_id(&self) -> &str {
        self.inner.peer_id()
    }

    pub fn granted_permissions(&self) -> PermissionBits {
        self.granted_permissions
    }

    pub fn remote_client_name(&self) -> Option<&str> {
        self.remote_client_name.as_deref()
    }

    pub fn tls_info(&self) -> TlsSessionInfo {
        self.inner.tls_info()
    }

    pub fn active_path(&self) -> Option<PathSnapshot> {
        self.inner.active_path()
    }

    pub fn all_paths(&self) -> Vec<PathSnapshot> {
        self.inner.all_paths()
    }

    pub fn subscribe_path_events(&self) -> broadcast::Receiver<PathEvent> {
        self.inner.subscribe_path_events()
    }

    pub fn quic_stats(&self) -> quinn::ConnectionStats {
        self.inner.connection().stats()
    }

    pub fn video_rx_stats(&self) -> VideoRxStatsSnapshot {
        self.video_rx_counters.snapshot()
    }

    /// Latest H.264 GOP epoch admitted by the receiver fence.
    pub fn active_rx_gop_id(&self) -> u64 {
        self.active_rx_gop_id.load(Ordering::Acquire)
    }

    /// Current active outbound video uni-stream `(gop_id, quinn_priority)` if opened.
    pub async fn active_video_stream_info(&self) -> Option<(u64, i32)> {
        let guard = self.video_stream_tx.lock().await;
        guard
            .as_ref()
            .and_then(|a| a.stream.priority().ok().map(|p| (a.gop_id, p)))
    }

    /// Current Quinn stream priority of the `AuthControl` send stream.
    pub async fn control_stream_priority(&self) -> Option<i32> {
        self.control_tx.lock().await.priority().ok()
    }

    /// Current Quinn stream priority of the `InputReliable` send stream if opened.
    pub async fn input_stream_priority(&self) -> Option<i32> {
        self.input_tx
            .lock()
            .await
            .as_ref()
            .and_then(|s| s.priority().ok())
    }

    /// Current Quinn stream priority of the `ClipboardSync` send stream if opened.
    pub async fn clipboard_stream_priority(&self) -> Option<i32> {
        self.clipboard_tx
            .lock()
            .await
            .as_ref()
            .and_then(|s| s.priority().ok())
    }

    // -------------------------------------------------------------------------
    // QUIC Datagram Channels (低延迟、不可靠传输)
    // -------------------------------------------------------------------------

    /// 1. 屏幕视频：一次性预分配连续 `BytesMut` 按当前 QUIC Datagram MTU 零拷贝切片并发送。
    pub fn send_video_frame(
        &self,
        frame_id: u32,
        pts_us: u64,
        codec: VideoCodec,
        is_keyframe: bool,
        payload: &[u8],
    ) -> Result<usize> {
        let max_dg = self
            .inner
            .max_datagram_size()
            .unwrap_or(DEFAULT_VIDEO_CHUNK_PAYLOAD + VIDEO_CHUNK_HEADER_LEN);
        // VideoChunk header is 19 bytes.
        let max_chunk_payload = max_dg.saturating_sub(24).clamp(256, DEFAULT_VIDEO_CHUNK_PAYLOAD);
        let datagrams = encode_video_frame_datagrams(
            frame_id,
            pts_us,
            codec,
            is_keyframe,
            payload,
            max_chunk_payload,
        )?;
        let count = datagrams.len();
        for dgram in datagrams {
            self.inner.send_datagram(dgram)?;
        }
        Ok(count)
    }

    /// 1b. 屏幕视频（单向可靠有序 QUIC Uni-Stream，按 H.264 GOP 时代栅栏轮转、设置 +50/-10 优先级、
    /// 旧流滞留 >150ms 主动 reset，并通过 Quinn `write_all_chunks` 单次提交消除拷贝与分散写）。
    pub async fn send_video_frame_stream(
        &self,
        frame_id: u32,
        pts_us: u64,
        codec: VideoCodec,
        is_keyframe: bool,
        payload: impl Into<Bytes>,
    ) -> Result<()> {
        let payload: Bytes = payload.into();
        let frame_hdr = encode_video_stream_frame_header(
            frame_id,
            pts_us,
            codec,
            is_keyframe,
            payload.len(),
        )?;

        let mut guard = self.video_stream_tx.lock().await;
        // Rotate to a fresh uni-stream at every H.264 IDR boundary (or codec switch) so an old GOP
        // can never stall or interleave with a new GOP.
        let should_rotate = guard
            .as_ref()
            .is_some_and(|old| (codec == VideoCodec::H264 && is_keyframe) || old.codec != codec);
        if should_rotate {
            if let Some(mut old) = guard.take() {
                // Scale old-GOP drain budget with live QUIC RTT (2.5x RTT, clamped 250ms..3s) so
                // high-RTT WAN/relay links (>150ms RTT) never abort an in-flight GOP before its FIN is ACKed.
                let rtt = self.inner.connection().rtt();
                let stall_threshold = rtt
                    .mul_f32(2.5)
                    .clamp(OLD_GOP_STALL_MIN, OLD_GOP_STALL_MAX);
                if old.last_write_duration > stall_threshold {
                    let _ = old.stream.reset(VIDEO_STREAM_ERR_SUPERSEDED.into());
                } else {
                    let _ = old.stream.set_priority(STREAM_PRIORITY_VIDEO_STALE);
                    let _ = old.stream.finish();
                    tokio::spawn(async move {
                        if tokio::time::timeout(stall_threshold, old.stream.stopped())
                            .await
                            .is_err()
                        {
                            let _ = old.stream.reset(VIDEO_STREAM_ERR_SUPERSEDED.into());
                        }
                    });
                }
            }
        }

        if guard.is_none() {
            let gop_id = self.next_video_gop_id.fetch_add(1, Ordering::Relaxed);
            let send = self.inner.open_uni().await?;
            let _ = send.set_priority(STREAM_PRIORITY_VIDEO_ACTIVE);
            *guard = Some(ActiveVideoStream {
                stream: send,
                gop_id,
                codec,
                header_written: false,
                last_write_duration: Duration::ZERO,
                hdr_slab: BytesMut::with_capacity(4096),
            });
        }

        let active = guard.as_mut().unwrap();
        active
            .hdr_slab
            .reserve(VIDEO_STREAM_HEADER_LEN + VIDEO_STREAM_FRAME_HEADER_LEN);
        if !active.header_written {
            active
                .hdr_slab
                .extend_from_slice(&encode_video_stream_header(active.gop_id));
        }
        active.hdr_slab.extend_from_slice(&frame_hdr);
        let hdr_bytes = active.hdr_slab.split().freeze();

        let write_start = Instant::now();
        let write_res = if payload.is_empty() {
            let mut chunks = [hdr_bytes];
            active.stream.write_all_chunks(&mut chunks).await
        } else {
            let mut chunks = [hdr_bytes, payload];
            active.stream.write_all_chunks(&mut chunks).await
        };
        let write_dur = write_start.elapsed();

        if let Err(err) = write_res {
            *guard = None;
            return Err(err.into());
        }
        active.header_written = true;
        active.last_write_duration = write_dur;
        Ok(())
    }

    /// Immediately resets the active video stream (used when skipping a stalled GOP under severe congestion).
    pub async fn reset_video_stream(&self) {
        if let Some(mut old) = self.video_stream_tx.lock().await.take() {
            let _ = old.stream.reset(VIDEO_STREAM_ERR_SUPERSEDED.into());
        }
    }

    /// 2. 实时音频：通过 QUIC Datagram 低延迟发送音频帧。
    pub fn send_audio_frame(
        &self,
        seq: u32,
        pts_us: u64,
        codec: AudioCodec,
        channels: u8,
        sample_rate_khz: u8,
        payload: impl Into<Bytes>,
    ) -> Result<()> {
        let dg = AppDatagram::AudioFrame {
            seq,
            pts_us,
            codec,
            channels,
            sample_rate_khz,
            payload: payload.into(),
        };
        self.inner.send_datagram(dg.encode())
    }

    /// 3b. 硬件指针状态：通过 14 字节 QUIC Datagram 发送 Host 硬件光标位置与可见性（静止画面下仍可 144Hz 丝滑更新）。
    pub fn send_cursor_state(
        &self,
        seq: u32,
        visible: bool,
        x_norm: u16,
        y_norm: u16,
        shape_id: u32,
    ) -> Result<()> {
        let dg = AppDatagram::CursorState {
            seq,
            visible,
            x_norm,
            y_norm,
            shape_id,
        };
        self.inner.send_datagram(dg.encode())
    }

    /// 3. 鼠标移动：通过 QUIC Datagram 发送低延迟指针坐标（乱序旧包将被对端自动丢弃）。
    pub fn send_mouse_move(
        &self,
        seq: u32,
        mode: MouseMoveMode,
        display_id: u8,
        x: i32,
        y: i32,
    ) -> Result<()> {
        let dg = AppDatagram::MouseMove {
            seq,
            mode,
            display_id,
            x,
            y,
        };
        self.inner.send_datagram(dg.encode())
    }

    /// 4. 网络探测：通过 QUIC Datagram 发送带可选 MTU 填充字节的端到端探针并测算 RTT。
    pub async fn probe_network(
        &self,
        padding_len: u16,
        timeout: Duration,
    ) -> Result<NetProbeResult> {
        let probe_id = self.next_probe_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending_net_probes.lock().insert(probe_id, tx);

        let dg = AppDatagram::NetProbe {
            probe_id,
            is_ack: false,
            send_ts_us: now_unix_us(),
            peer_rx_ts_us: 0,
            padding_len,
        };
        let encoded = dg.encode();
        let payload_bytes = encoded.len();
        let sent_at = Instant::now();
        if let Err(err) = self.inner.send_datagram(encoded) {
            self.pending_net_probes.lock().remove(&probe_id);
            return Err(err);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok((ack_at, peer_rx_ts_us))) => Ok(NetProbeResult {
                probe_id,
                rtt: ack_at.saturating_duration_since(sent_at),
                payload_bytes,
                peer_rx_ts_us,
            }),
            Ok(Err(_)) => {
                self.pending_net_probes.lock().remove(&probe_id);
                bail!("net probe channel closed")
            }
            Err(_) => {
                self.pending_net_probes.lock().remove(&probe_id);
                bail!("net probe #{probe_id} timed out after {timeout:?}")
            }
        }
    }

    // -------------------------------------------------------------------------
    // QUIC Stream Channels (可靠、有序传输)
    // -------------------------------------------------------------------------

    /// 5. 授权与控制指令：在持久化可靠的 AuthControl QUIC Stream 上发送控制指令。
    pub async fn send_control(&self, msg: &AuthControlMsg) -> Result<()> {
        let mut guard = self.control_tx.lock().await;
        write_auth_control_msg(&mut *guard, msg).await?;
        Ok(())
    }

    /// 6. 键盘与鼠标按键：在持久化可靠的 InputReliable QUIC Stream 上有序发送按键/滚轮事件。
    pub async fn send_input(&self, event: ReliableInputEvent) -> Result<()> {
        let mut guard = self.input_tx.lock().await;
        if guard.is_none() {
            let (mut send, _recv) = self.inner.open_bi().await?;
            let _ = send.set_priority(STREAM_PRIORITY_INPUT_RELIABLE);
            write_stream_kind(&mut send, StreamKind::InputReliable).await?;
            *guard = Some(send);
        }
        let send = guard.as_mut().unwrap();
        if let Err(err) = write_reliable_input(send, &event).await {
            *guard = None;
            return Err(err.into());
        }
        Ok(())
    }

    /// 7. 剪贴板同步：在持久化可靠的 ClipboardSync QUIC Stream 上发送带 SHA-256 校验的剪贴板内容。
    pub async fn send_clipboard(&self, msg: &ClipboardSyncMsg) -> Result<()> {
        let mut guard = self.clipboard_tx.lock().await;
        if guard.is_none() {
            let (mut send, _recv) = self.inner.open_bi().await?;
            let _ = send.set_priority(STREAM_PRIORITY_CLIPBOARD);
            write_stream_kind(&mut send, StreamKind::ClipboardSync).await?;
            *guard = Some(send);
        }
        let send = guard.as_mut().unwrap();
        if let Err(err) = write_clipboard_msg(send, msg).await {
            *guard = None;
            return Err(err.into());
        }
        Ok(())
    }

    /// 8a. 文件传输（内存字节）：开启独立可靠的 FileTransfer QUIC Stream，支持断点续传偏移与全量 SHA-256 校验。
    pub async fn send_file_bytes(
        &self,
        file_name: impl Into<String>,
        data: &[u8],
    ) -> Result<FileTransferSummary> {
        let file_name = file_name.into();
        let transfer_id = self.next_transfer_id.fetch_add(1, Ordering::Relaxed);
        let sha256: [u8; 32] = Sha256::digest(data).into();
        let total_size = data.len() as u64;

        let (mut send, mut recv) = self.inner.open_bi().await?;
        let _ = send.set_priority(STREAM_PRIORITY_FILE_TRANSFER);
        write_stream_kind(&mut send, StreamKind::FileTransfer).await?;
        write_file_frame(
            &mut send,
            &FileTransferFrame::Offer {
                transfer_id,
                file_name: file_name.clone(),
                total_size,
                sha256,
            },
        )
        .await?;

        let start_offset = match read_file_frame(&mut recv).await? {
            FileTransferFrame::Accept {
                transfer_id: tid,
                start_offset,
            } if tid == transfer_id => start_offset,
            FileTransferFrame::Reject { reason, .. } => {
                bail!("peer rejected file transfer '{file_name}': {reason}")
            }
            other => bail!("unexpected response to file offer: {other:?}"),
        };

        let mut offset = (start_offset as usize).min(data.len());
        while offset < data.len() {
            let end = (offset + MAX_FILE_CHUNK_BYTES).min(data.len());
            write_file_frame(
                &mut send,
                &FileTransferFrame::Chunk {
                    offset: offset as u64,
                    data: Bytes::copy_from_slice(&data[offset..end]),
                },
            )
            .await?;
            offset = end;
        }

        write_file_frame(
            &mut send,
            &FileTransferFrame::Complete {
                transfer_id,
                total_bytes: total_size,
                sha256,
            },
        )
        .await?;
        let _ = send.finish();

        match read_file_frame(&mut recv).await? {
            FileTransferFrame::Verified {
                transfer_id: tid,
                ok: true,
                ..
            } if tid == transfer_id => Ok(FileTransferSummary {
                transfer_id,
                file_name,
                total_bytes: total_size,
                sha256,
            }),
            FileTransferFrame::Verified {
                ok: false, message, ..
            } => bail!("peer reported file verification failure: {message}"),
            other => bail!("unexpected verification frame: {other:?}"),
        }
    }

    /// 8b. 文件传输（磁盘流式发送）：先计算 SHA-256，再按对端返回的 `start_offset` 流式分块发送大文件。
    pub async fn send_file_path(&self, path: &Path) -> Result<FileTransferSummary> {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid file name for {}", path.display()))?
            .to_string();

        let mut f = tokio::fs::File::open(path).await?;
        let total_size = f.metadata().await?.len();

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; MAX_FILE_CHUNK_BYTES];
        loop {
            let n = f.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let sha256: [u8; 32] = hasher.finalize().into();

        let transfer_id = self.next_transfer_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self.inner.open_bi().await?;
        let _ = send.set_priority(STREAM_PRIORITY_FILE_TRANSFER);
        write_stream_kind(&mut send, StreamKind::FileTransfer).await?;
        write_file_frame(
            &mut send,
            &FileTransferFrame::Offer {
                transfer_id,
                file_name: file_name.clone(),
                total_size,
                sha256,
            },
        )
        .await?;

        let start_offset = match read_file_frame(&mut recv).await? {
            FileTransferFrame::Accept {
                transfer_id: tid,
                start_offset,
            } if tid == transfer_id => start_offset.min(total_size),
            FileTransferFrame::Reject { reason, .. } => {
                bail!("peer rejected file transfer '{file_name}': {reason}")
            }
            other => bail!("unexpected response to file offer: {other:?}"),
        };

        f.seek(std::io::SeekFrom::Start(start_offset)).await?;
        let mut offset = start_offset;
        loop {
            let n = f.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            write_file_frame(
                &mut send,
                &FileTransferFrame::Chunk {
                    offset,
                    data: Bytes::copy_from_slice(&buf[..n]),
                },
            )
            .await?;
            offset += n as u64;
        }

        write_file_frame(
            &mut send,
            &FileTransferFrame::Complete {
                transfer_id,
                total_bytes: total_size,
                sha256,
            },
        )
        .await?;
        let _ = send.finish();

        match read_file_frame(&mut recv).await? {
            FileTransferFrame::Verified {
                transfer_id: tid,
                ok: true,
                ..
            } if tid == transfer_id => Ok(FileTransferSummary {
                transfer_id,
                file_name,
                total_bytes: total_size,
                sha256,
            }),
            FileTransferFrame::Verified {
                ok: false, message, ..
            } => bail!("peer reported file verification failure: {message}"),
            other => bail!("unexpected verification frame: {other:?}"),
        }
    }

    pub fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        self.inner.close();
    }
}

impl Drop for RemoteSession {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Resolves to `true` only once a strictly newer GOP epoch (`> my_gop_id`) has been admitted.
/// Never returns spuriously so `tokio::select!` never cancels an in-flight stream read unless superseded.
async fn wait_for_newer_gop(gop_watch: &mut watch::Receiver<u64>, my_gop_id: u64) -> bool {
    loop {
        if *gop_watch.borrow_and_update() > my_gop_id {
            return true;
        }
        if gop_watch.changed().await.is_err() {
            return false;
        }
    }
}

/// Resolves only once session shutdown is signaled (or the watch sender drops).
async fn wait_for_shutdown(shut: &mut watch::Receiver<bool>) {
    loop {
        if *shut.borrow_and_update() {
            return;
        }
        if shut.changed().await.is_err() {
            return;
        }
    }
}

fn now_unix_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}
