use anyhow::{Context, Result};
use bytes::Bytes;
use p2p_core::{NodeConfig, P2pNode, ReassembledVideoFrame, RemoteSession};
use p2p_media::{
    AudioCapturer, AudioPlayer, AutoVideoDecoder, AutoVideoEncoder, CapturedStepFrame,
    CursorShapeData, DecodedGpuFrame, DecodedPixelFormat, GpuNv12Frame, HighResTimerGuard,
    ScreenCapturer, SystemClipboard, SystemInputInjector, VideoEncoderPreference,
};
use p2p_proto::app::{
    decode_rgba_rle, encode_rgba_rle, AuthControlMsg, MouseMoveMode, PermissionBits,
    ReliableInputEvent, VideoCodec,
};
use p2p_proto::crypto::CertFingerprint;
use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppMode {
    Client,
    Host,
}

#[derive(Debug, Clone)]
pub struct SessionParams {
    pub mode: AppMode,
    pub signal_addr: String,
    pub probe_v4: String,
    pub probe_v6: String,
    pub server_fp: String,
    pub peer_id: String,
    pub target_peer_id: String,
    pub secret: String,
    pub encoder_pref: VideoEncoderPreference,
    pub max_width: u32,
    pub max_height: u32,
    pub target_fps: u8,
    pub bitrate_kbps: u32,
    pub audio_enabled: bool,
    pub download_dir: PathBuf,
}

impl Default for SessionParams {
    fn default() -> Self {
        Self {
            mode: AppMode::Client,
            signal_addr: "207.58.173.11:7000".into(),
            probe_v4: "207.58.173.11:7001".into(),
            probe_v6: String::new(),
            server_fp: String::new(),
            peer_id: format!("pc-{}", rand_suffix()),
            target_peer_id: "host-1".into(),
            secret: "my-pass".into(),
            encoder_pref: VideoEncoderPreference::Auto,
            max_width: 1280,
            max_height: 720,
            target_fps: 30,
            bitrate_kbps: 4000,
            audio_enabled: true,
            download_dir: PathBuf::from("./downloads"),
        }
    }
}

fn rand_suffix() -> u16 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1000);
    (t % 9000 + 1000) as u16
}

/// Commands sent from the winit/wgpu UI thread to the active session worker.
#[derive(Debug)]
pub enum UiToWorkerCmd {
    MouseMove { x_norm: u16, y_norm: u16 },
    Input(ReliableInputEvent),
    RequestKeyframe,
    SetAudioEnabled(bool),
    SendFile(PathBuf),
    Disconnect,
}

/// Decoded remote hardware cursor bitmap waiting for GPU upload on the Client.
#[derive(Debug, Clone)]
pub struct SharedCursorShape {
    pub width: u32,
    pub height: u32,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub rgba: Vec<u8>,
}

/// Shared live state read by the wgpu/egui render loop without blocking.
pub struct SharedSessionState {
    pub running: AtomicBool,
    pub connected: AtomicBool,
    pub audio_enabled: AtomicBool,
    pub status_text: Mutex<String>,
    pub tls_summary: Mutex<String>,
    pub active_path_summary: Mutex<String>,
    pub codec_summary: Mutex<String>,
    pub rtt_ms: Mutex<Option<f64>>,
    pub fps: Mutex<f32>,
    pub mbps: Mutex<f32>,
    pub dropped_frames: AtomicU64,
    pub latest_frame: Mutex<Option<DecodedGpuFrame>>,
    /// 3-slot ping-pong buffer pool recycled from the wgpu render thread back to the decode thread
    /// so steady-state NV12/RGBA decoding performs zero per-frame heap allocations.
    pub recycled_frame_bufs: Mutex<Vec<Vec<u8>>>,
    pub frame_generation: AtomicU64,
    pub cursor_pos: Mutex<(bool, u16, u16)>,
    pub cursor_shape: Mutex<Option<SharedCursorShape>>,
    pub cursor_shape_generation: AtomicU64,
    pub logs: Mutex<VecDeque<String>>,
}

impl Default for SharedSessionState {
    fn default() -> Self {
        Self {
            running: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            audio_enabled: AtomicBool::new(true),
            status_text: Mutex::new("Ready — choose Host or Client mode and start".into()),
            tls_summary: Mutex::new("-".into()),
            active_path_summary: Mutex::new("-".into()),
            codec_summary: Mutex::new("-".into()),
            rtt_ms: Mutex::new(None),
            fps: Mutex::new(0.0),
            mbps: Mutex::new(0.0),
            dropped_frames: AtomicU64::new(0),
            latest_frame: Mutex::new(None),
            recycled_frame_bufs: Mutex::new(Vec::with_capacity(3)),
            frame_generation: AtomicU64::new(0),
            cursor_pos: Mutex::new((false, 0, 0)),
            cursor_shape: Mutex::new(None),
            cursor_shape_generation: AtomicU64::new(0),
            logs: Mutex::new(VecDeque::with_capacity(64)),
        }
    }
}

impl SharedSessionState {
    pub fn push_log(&self, line: impl Into<String>) {
        let mut q = self.logs.lock();
        if q.len() >= 80 {
            q.pop_front();
        }
        q.push_back(line.into());
    }

    pub fn set_status(&self, s: impl Into<String>) {
        let s = s.into();
        self.push_log(s.clone());
        *self.status_text.lock() = s;
    }

    /// Checks out a pre-allocated pixel buffer from the ping-pong pool for the decode thread.
    pub fn checkout_frame_buf(&self) -> Vec<u8> {
        self.recycled_frame_bufs.lock().pop().unwrap_or_default()
    }

    /// Returns a pixel buffer to the ping-pong pool after GPU texture upload (keeps up to 3 buffers).
    pub fn recycle_frame_buf(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 {
            return;
        }
        buf.clear();
        let mut pool = self.recycled_frame_bufs.lock();
        if pool.len() < 3 {
            pool.push(buf);
        }
    }

    /// Publishes a newly decoded GPU frame and immediately recycles any unrendered previous frame's buffer.
    pub fn publish_frame(&self, frame: DecodedGpuFrame) {
        let replaced = self.latest_frame.lock().replace(frame);
        self.frame_generation.fetch_add(1, Ordering::Release);
        if let Some(old) = replaced {
            self.recycle_frame_buf(old.data);
        }
    }

    /// Takes the newest decoded GPU frame for upload on the render thread.
    pub fn take_latest_frame(&self) -> Option<DecodedGpuFrame> {
        self.latest_frame.lock().take()
    }
}

pub struct WorkerHandle {
    pub cmd_tx: mpsc::UnboundedSender<UiToWorkerCmd>,
    shutdown_tx: watch::Sender<bool>,
}

impl WorkerHandle {
    pub fn stop(&self) {
        let _ = self.cmd_tx.send(UiToWorkerCmd::Disconnect);
        let _ = self.shutdown_tx.send(true);
    }
}

/// Codec-aware handoff queue between the QUIC receive task and the blocking video decode thread:
/// - Independent keyframes (JPEG/RGBA): 1-slot latest-frame overwrite (zero queue lag).
/// - Inter-frame H.264: ordered bounded FIFO; on overflow skips to next IDR and triggers PLI.
struct DecodeQueue {
    inner: Mutex<DecodeQueueInner>,
    cv: Condvar,
}

struct DecodeQueueInner {
    frames: VecDeque<ReassembledVideoFrame>,
    closed: bool,
    wait_for_h264_idr: bool,
}

impl DecodeQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(DecodeQueueInner {
                frames: VecDeque::with_capacity(8),
                closed: false,
                wait_for_h264_idr: false,
            }),
            cv: Condvar::new(),
        })
    }

    /// Returns `true` if an H.264 overflow occurred and caller should request a keyframe.
    fn push(&self, frame: ReassembledVideoFrame) -> bool {
        let mut g = self.inner.lock();
        if g.closed {
            return false;
        }
        let mut need_pli = false;
        if frame.codec == VideoCodec::H264 {
            if g.wait_for_h264_idr {
                if frame.is_keyframe {
                    g.wait_for_h264_idr = false;
                } else {
                    return false;
                }
            }
            if g.frames.len() >= 12 {
                g.frames.clear();
                if frame.is_keyframe {
                    g.frames.push_back(frame);
                } else {
                    g.wait_for_h264_idr = true;
                    need_pli = true;
                }
            } else {
                g.frames.push_back(frame);
            }
        } else {
            // Independent frame (JPEG / RawRgba): keep ONLY the newest frame for lowest latency.
            g.frames.clear();
            g.frames.push_back(frame);
        }
        self.cv.notify_one();
        need_pli
    }

    fn pop_blocking(&self) -> Option<ReassembledVideoFrame> {
        let mut g = self.inner.lock();
        loop {
            if let Some(f) = g.frames.pop_front() {
                return Some(f);
            }
            if g.closed {
                return None;
            }
            self.cv.wait(&mut g);
        }
    }

    fn close(&self) {
        let mut g = self.inner.lock();
        g.closed = true;
        self.cv.notify_all();
    }
}

struct OutboundVideoPacket {
    frame_id: u32,
    pts_us: u64,
    codec: VideoCodec,
    is_keyframe: bool,
    data: Bytes,
}

/// Spawns a background Tokio runtime thread running either Client or Host mode.
pub fn spawn_session_worker(
    params: SessionParams,
    shared: Arc<SharedSessionState>,
    wake_ui: Arc<dyn Fn() + Send + Sync>,
) -> WorkerHandle {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    shared.running.store(true, Ordering::SeqCst);
    shared.connected.store(false, Ordering::SeqCst);
    shared.dropped_frames.store(0, Ordering::Relaxed);
    shared
        .audio_enabled
        .store(params.audio_enabled, Ordering::SeqCst);
    *shared.latest_frame.lock() = None;
    shared.set_status(match params.mode {
        AppMode::Client => format!(
            "Connecting to '{}' via {}...",
            params.target_peer_id, params.signal_addr
        ),
        AppMode::Host => format!("Starting Host '{}' on {}...", params.peer_id, params.signal_addr),
    });
    wake_ui();

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                shared.set_status(format!("Failed to start Tokio runtime: {err}"));
                shared.running.store(false, Ordering::SeqCst);
                wake_ui();
                return;
            }
        };

        rt.block_on(async move {
            let res = match params.mode {
                AppMode::Client => {
                    run_client(params, Arc::clone(&shared), Arc::clone(&wake_ui), cmd_rx, shutdown_rx)
                        .await
                }
                AppMode::Host => {
                    run_host(params, Arc::clone(&shared), Arc::clone(&wake_ui), shutdown_rx).await
                }
            };
            if let Err(err) = res {
                shared.set_status(format!("Session ended with error: {err:#}"));
            } else {
                shared.set_status("Disconnected");
            }
            shared.connected.store(false, Ordering::SeqCst);
            shared.running.store(false, Ordering::SeqCst);
            wake_ui();
        });
    });

    WorkerHandle {
        cmd_tx,
        shutdown_tx,
    }
}

fn build_node_cfg(params: &SessionParams) -> Result<NodeConfig> {
    let signal: SocketAddr = params
        .signal_addr
        .trim()
        .parse()
        .with_context(|| format!("invalid signal address '{}'", params.signal_addr))?;
    let mut cfg = NodeConfig::new(params.peer_id.trim(), signal);
    if !params.probe_v4.trim().is_empty() {
        cfg.probe_v4_addr = Some(
            params
                .probe_v4
                .trim()
                .parse()
                .with_context(|| format!("invalid probe-v4 address '{}'", params.probe_v4))?,
        );
    }
    if !params.probe_v6.trim().is_empty() {
        cfg.probe_v6_addr = Some(
            params
                .probe_v6
                .trim()
                .parse()
                .with_context(|| format!("invalid probe-v6 address '{}'", params.probe_v6))?,
        );
    }
    if !params.server_fp.trim().is_empty() {
        cfg.server_cert_fp = Some(
            CertFingerprint::from_hex(params.server_fp.trim())
                .context("invalid server_fp (must be 64-char hex SHA-256)")?,
        );
    }
    Ok(cfg)
}

async fn run_client(
    params: SessionParams,
    shared: Arc<SharedSessionState>,
    wake_ui: Arc<dyn Fn() + Send + Sync>,
    mut cmd_rx: mpsc::UnboundedReceiver<UiToWorkerCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let cfg = build_node_cfg(&params)?;
    let node = tokio::select! {
        _ = shutdown_rx.changed() => {
            if *shutdown_rx.borrow() { return Ok(()); }
            anyhow::bail!("cancelled");
        }
        res = P2pNode::start(cfg) => res?,
    };
    shared.push_log(format!(
        "Registered as '{}' | cert_fp={}",
        node.peer_id(),
        node.cert_fingerprint()
    ));
    shared.push_log(format!(
        "Dialing peer '{}' (P0..P5 parallel probe)...",
        params.target_peer_id
    ));
    wake_ui();

    let raw = tokio::select! {
        _ = shutdown_rx.changed() => {
            node.shutdown();
            return Ok(());
        }
        res = node.connect(params.target_peer_id.trim()) => res?,
    };
    let tls = raw.tls_info();
    *shared.tls_summary.lock() = format!(
        "{} | ALPN={} | Peer={}",
        tls.tls_version,
        tls.alpn.as_deref().unwrap_or("-"),
        tls.peer_cert_fp
            .map(|f| f.to_hex()[..16].to_string())
            .unwrap_or_else(|| "-".into())
    );

    let (remote, mut channels) = RemoteSession::connect_client(
        raw,
        format!("P2Premote-Desktop({})", params.peer_id),
        &params.secret,
        PermissionBits::ALL,
    )
    .await?;
    let remote = Arc::new(remote);
    shared.connected.store(true, Ordering::SeqCst);
    shared.set_status(format!("Connected to '{}'", params.target_peer_id));
    wake_ui();

    // Request initial video profile & keyframe
    let desired_codec = match params.encoder_pref {
        VideoEncoderPreference::AdaptiveJpeg => VideoCodec::Jpeg,
        VideoEncoderPreference::Auto | VideoEncoderPreference::H264Hardware => VideoCodec::H264,
    };
    let _ = remote
        .send_control(&AuthControlMsg::SetVideoProfile {
            width: params.max_width as u16,
            height: params.max_height as u16,
            fps: params.target_fps,
            bitrate_kbps: params.bitrate_kbps,
            codec: desired_codec,
        })
        .await;
    let _ = remote.send_control(&AuthControlMsg::RequestKeyframe).await;
    let _ = remote
        .send_control(&AuthControlMsg::SetAudioEnabled {
            enabled: params.audio_enabled,
        })
        .await;

    // 1. Codec-aware video decode pipeline (dedicated blocking thread + immediate UI wake)
    let dec_queue = DecodeQueue::new();
    let dq_feeder = Arc::clone(&dec_queue);
    let pli_remote = Arc::clone(&remote);
    tokio::spawn(async move {
        let mut last_pli: Option<Instant> = None;
        while let Some(frame) = channels.video_rx.recv().await {
            if dq_feeder.push(frame) {
                let pli_cooldown = pli_remote
                    .quic_stats()
                    .path
                    .rtt
                    .mul_f32(2.0)
                    .clamp(Duration::from_millis(500), Duration::from_millis(2500));
                let ok_pli = last_pli
                    .map(|t| t.elapsed() >= pli_cooldown)
                    .unwrap_or(true);
                if ok_pli {
                    last_pli = Some(Instant::now());
                    let _ = pli_remote
                        .send_control(&AuthControlMsg::RequestKeyframe)
                        .await;
                }
            }
        }
        dq_feeder.close();
    });

    let shared_vid = Arc::clone(&shared);
    let wake_vid = Arc::clone(&wake_ui);
    let dq_consumer = Arc::clone(&dec_queue);
    let vid_stat_remote = Arc::clone(&remote);
    std::thread::spawn(move || {
        let mut decoder = AutoVideoDecoder::new();
        let mut logged_backend = String::new();
        let mut frames_in_sec = 0u32;
        let mut bytes_in_sec = 0usize;
        let mut last_stat = Instant::now();

        while let Some(vframe) = dq_consumer.pop_blocking() {
            bytes_in_sec += vframe.payload.len();
            let codec_label = match vframe.codec {
                VideoCodec::H264 => "H.264",
                VideoCodec::Jpeg => "JPEG",
                VideoCodec::RawRgba => "RGBA",
                other => {
                    warn!(?other, "unsupported incoming codec");
                    continue;
                }
            };
            let mut buf = shared_vid.checkout_frame_buf();
            match decoder.decode_into(vframe.codec, &vframe.payload, &mut buf) {
                Ok(Some((width, height, format))) => {
                    let backend = decoder.backend_name();
                    if logged_backend != backend {
                        logged_backend = backend.to_string();
                        shared_vid.push_log(format!(
                            "[Video RX] decoder backend: {backend} ({width}x{height})"
                        ));
                    }
                    let rx_stats = vid_stat_remote.video_rx_stats();
                    let mode_tag = if rx_stats.stream_frames_received > 0 {
                        "Stream"
                    } else {
                        "Dgram"
                    };
                    let fmt_tag = match format {
                        DecodedPixelFormat::Nv12 { .. } => {
                            if backend.contains("DXVA") {
                                "DXVA-NV12"
                            } else {
                                "NV12"
                            }
                        }
                        DecodedPixelFormat::Rgba => "RGBA",
                    };
                    *shared_vid.codec_summary.lock() = format!(
                        "{} {} {} ({}x{})",
                        codec_label, fmt_tag, mode_tag, width, height
                    );
                    shared_vid
                        .dropped_frames
                        .store(rx_stats.frames_dropped_incomplete, Ordering::Relaxed);
                    shared_vid.publish_frame(DecodedGpuFrame {
                        width,
                        height,
                        format,
                        data: buf,
                    });
                    frames_in_sec += 1;
                    wake_vid();
                }
                Ok(None) => {
                    shared_vid.recycle_frame_buf(buf);
                }
                Err(err) => {
                    shared_vid.recycle_frame_buf(buf);
                    warn!(%err, "video decode error");
                }
            }
            let elapsed = last_stat.elapsed();
            if elapsed >= Duration::from_secs(1) {
                let secs = elapsed.as_secs_f32();
                *shared_vid.fps.lock() = frames_in_sec as f32 / secs;
                *shared_vid.mbps.lock() = (bytes_in_sec as f32 * 8.0) / (secs * 1_000_000.0);
                frames_in_sec = 0;
                bytes_in_sec = 0;
                last_stat = Instant::now();
                wake_vid();
            }
        }
    });

    // 1b. Ultra-low-latency remote hardware cursor position (Datagram) & bitmap shape (AuthControl)
    {
        let shared_cur = Arc::clone(&shared);
        let wake_cur = Arc::clone(&wake_ui);
        tokio::spawn(async move {
            while let Some(ev) = channels.cursor_rx.recv().await {
                *shared_cur.cursor_pos.lock() = (ev.visible, ev.x_norm, ev.y_norm);
                wake_cur();
            }
        });
    }
    {
        let shared_ctrl = Arc::clone(&shared);
        let wake_ctrl = Arc::clone(&wake_ui);
        tokio::spawn(async move {
            while let Some(msg) = channels.control_rx.recv().await {
                if let AuthControlMsg::CursorShape {
                    width,
                    height,
                    hotspot_x,
                    hotspot_y,
                    rgba_rle_hex,
                    ..
                } = msg
                {
                    let max_px = (width as usize).saturating_mul(height as usize);
                    if max_px > 0 && max_px <= 64 * 64 {
                        if let Ok(rle) = hex::decode(&rgba_rle_hex) {
                            if let Ok(rgba) = decode_rgba_rle(&rle, max_px) {
                                if rgba.len() == max_px * 4 {
                                    *shared_ctrl.cursor_shape.lock() = Some(SharedCursorShape {
                                        width: width as u32,
                                        height: height as u32,
                                        hotspot_x,
                                        hotspot_y,
                                        rgba,
                                    });
                                    shared_ctrl
                                        .cursor_shape_generation
                                        .fetch_add(1, Ordering::Release);
                                    wake_ctrl();
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    // 2. Real-time WASAPI audio playback task
    let shared_audio = Arc::clone(&shared);
    std::thread::spawn(move || {
        let mut player = AudioPlayer::new().ok();
        while let Some(pkt) = channels.audio_rx.blocking_recv() {
            if !shared_audio.audio_enabled.load(Ordering::Relaxed) {
                continue;
            }
            if pkt.codec == p2p_proto::app::AudioCodec::Pcm16 {
                if let Some(ref mut p) = player {
                    p.play_pcm16(pkt.sample_rate_khz, pkt.channels, &pkt.payload);
                }
            }
        }
    });

    // 3. Bidirectional system clipboard sync
    let clip_remote_tx = Arc::clone(&remote);
    let mut clip_shut = shutdown_rx.clone();
    let clip_state = Arc::new(Mutex::new(SystemClipboard::new()));
    let clip_rx_state = Arc::clone(&clip_state);
    let shared_clip = Arc::clone(&shared);
    tokio::spawn(async move {
        while let Some(msg) = channels.clipboard_rx.recv().await {
            if let Err(err) = clip_rx_state.lock().apply_remote(&msg) {
                warn!(%err, "apply remote clipboard failed");
            } else {
                shared_clip.push_log(format!(
                    "[Clipboard] synced {} bytes from Host",
                    msg.data.len()
                ));
            }
        }
    });
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(350));
        loop {
            tokio::select! {
                _ = clip_shut.changed() => { if *clip_shut.borrow() { break; } }
                _ = interval.tick() => {
                    let changed = clip_state.lock().poll_local_change();
                    if let Some(msg) = changed {
                        let _ = clip_remote_tx.send_clipboard(&msg).await;
                    }
                }
            }
        }
    });

    // 4. Incoming file receiver
    let dl_dir = params.download_dir.clone();
    let shared_file = Arc::clone(&shared);
    tokio::spawn(async move {
        while let Some(incoming) = channels.incoming_files_rx.recv().await {
            let Some(safe_name) = incoming.safe_file_name() else {
                let _ = incoming.reject("unsafe file name").await;
                continue;
            };
            let dest = dl_dir.join(&safe_name);
            shared_file.push_log(format!(
                "[File RX] receiving '{}' ({} bytes)...",
                safe_name, incoming.total_size
            ));
            match incoming.accept_to_path(&dest, 0).await {
                Ok(sum) => shared_file.push_log(format!(
                    "[File RX] saved {} ({} bytes, sha256={})",
                    dest.display(),
                    sum.total_bytes,
                    &hex::encode(sum.sha256)[..16]
                )),
                Err(err) => shared_file.push_log(format!("[File RX Error] {err}")),
            }
        }
    });

    // 5. Periodic NetProbe + live PathEvent & active path telemetry updater
    let probe_remote = Arc::clone(&remote);
    let shared_probe = Arc::clone(&shared);
    let wake_probe = Arc::clone(&wake_ui);
    let mut probe_shut = shutdown_rx.clone();
    let mut path_evts = remote.subscribe_path_events();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = probe_shut.changed() => { if *probe_shut.borrow() { break; } }
                Ok(evt) = path_evts.recv() => {
                    match evt {
                        p2p_core::PathEvent::Switched { from, to, rtt_ms, .. } => {
                            *shared_probe.active_path_summary.lock() =
                                format!("{} ({:?})", to.0.short_code(), to.1);
                            shared_probe.push_log(format!(
                                "[Path] switched {} -> {} ({:?}, rtt={:.1}ms)",
                                from.map(|f| f.0.short_code()).unwrap_or("none"),
                                to.0.short_code(),
                                to.1,
                                rtt_ms.unwrap_or(0.0)
                            ));
                            wake_probe();
                        }
                        p2p_core::PathEvent::Degraded { priority, route, .. } => {
                            shared_probe.push_log(format!(
                                "[Path] degraded {} ({:?})",
                                priority.short_code(),
                                route
                            ));
                            wake_probe();
                        }
                        _ => {}
                    }
                }
                _ = interval.tick() => {
                    if let Some(p) = probe_remote.active_path() {
                        *shared_probe.active_path_summary.lock() = format!(
                            "{} ({:?})",
                            p.priority.short_code(),
                            p.route
                        );
                    }
                    shared_probe.dropped_frames.store(
                        probe_remote.video_rx_stats().frames_dropped_incomplete,
                        Ordering::Relaxed,
                    );
                    if let Ok(res) = probe_remote.probe_network(32, Duration::from_secs(2)).await {
                        *shared_probe.rtt_ms.lock() = Some(res.rtt.as_secs_f64() * 1000.0);
                    }
                    wake_probe();
                }
            }
        }
    });

    // 6. Main command loop from UI thread
    let mouse_seq = AtomicU32::new(1);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() { break; }
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else { break; };
                match cmd {
                    UiToWorkerCmd::MouseMove { x_norm, y_norm } => {
                        let seq = mouse_seq.fetch_add(1, Ordering::Relaxed);
                        let _ = remote.send_mouse_move(
                            seq,
                            MouseMoveMode::AbsoluteNormalized,
                            0,
                            x_norm as i32,
                            y_norm as i32,
                        );
                    }
                    UiToWorkerCmd::Input(ev) => {
                        let _ = remote.send_input(ev).await;
                    }
                    UiToWorkerCmd::RequestKeyframe => {
                        let _ = remote.send_control(&AuthControlMsg::RequestKeyframe).await;
                        shared.push_log("[Control] requested video keyframe");
                    }
                    UiToWorkerCmd::SetAudioEnabled(enabled) => {
                        shared.audio_enabled.store(enabled, Ordering::SeqCst);
                        let _ = remote.send_control(&AuthControlMsg::SetAudioEnabled { enabled }).await;
                    }
                    UiToWorkerCmd::SendFile(path) => {
                        let r_clone = Arc::clone(&remote);
                        let s_clone = Arc::clone(&shared);
                        tokio::spawn(async move {
                            s_clone.push_log(format!("[File TX] sending {}...", path.display()));
                            match r_clone.send_file_path(&path).await {
                                Ok(sum) => s_clone.push_log(format!(
                                    "[File TX] '{}' verified ({} bytes, sha256={})",
                                    sum.file_name,
                                    sum.total_bytes,
                                    &hex::encode(sum.sha256)[..16]
                                )),
                                Err(err) => s_clone.push_log(format!("[File TX Error] {err}")),
                            }
                        });
                    }
                    UiToWorkerCmd::Disconnect => {
                        let _ = remote
                            .send_control(&AuthControlMsg::Disconnect {
                                reason: "user disconnected".into(),
                            })
                            .await;
                        break;
                    }
                }
            }
        }
    }

    dec_queue.close();
    remote.close();
    node.shutdown();
    Ok(())
}

async fn run_host(
    params: SessionParams,
    shared: Arc<SharedSessionState>,
    wake_ui: Arc<dyn Fn() + Send + Sync>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let cfg = build_node_cfg(&params)?;
    let node = tokio::select! {
        _ = shutdown_rx.changed() => {
            return Ok(());
        }
        res = P2pNode::start(cfg) => res?,
    };
    *shared.tls_summary.lock() = format!(
        "TLSv1.3 | HostID={} | CertFP={}",
        node.peer_id(),
        &node.cert_fingerprint().to_hex()[..16]
    );
    shared.set_status(format!(
        "Host '{}' online — waiting for remote controller...",
        node.peer_id()
    ));
    wake_ui();

    loop {
        let raw_session = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() { break; }
                continue;
            }
            res = node.accept() => res?,
        };

        let peer_name = raw_session.peer_id().to_string();
        shared.push_log(format!("Incoming QUIC TLS 1.3 session from '{peer_name}'"));
        wake_ui();

        let (remote, mut channels) =
            match RemoteSession::accept_host(raw_session, &params.secret, PermissionBits::ALL).await
            {
                Ok(pair) => pair,
                Err(err) => {
                    shared.push_log(format!("[AUTH REJECT] {err}"));
                    wake_ui();
                    continue;
                }
            };

        let remote = Arc::new(remote);
        shared.connected.store(true, Ordering::SeqCst);
        shared.set_status(format!(
            "Hosting remote session for '{}'",
            remote.remote_client_name().unwrap_or(&peer_name)
        ));
        wake_ui();

        let (sess_stop_tx, sess_stop_rx) = watch::channel(false);
        let keyframe_req = Arc::new(AtomicBool::new(true));
        let audio_on = Arc::new(AtomicBool::new(params.audio_enabled));
        let profile = Arc::new(Mutex::new((
            params.max_width,
            params.max_height,
            params.target_fps,
            params.bitrate_kbps,
            params.encoder_pref,
        )));

        // Dedicated async video stream writer with bounded queue and RTT-adaptive stall budget.
        let (vtx, mut vrx) = mpsc::channel::<OutboundVideoPacket>(4);
        let stream_stalls = Arc::new(AtomicU64::new(0));
        let stream_remote = Arc::clone(&remote);
        let stream_kf = Arc::clone(&keyframe_req);
        let stream_stalls_tx = Arc::clone(&stream_stalls);
        let mut stream_stop = sess_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stream_stop.changed() => {
                        if *stream_stop.borrow() { break; }
                    }
                    pkt = vrx.recv() => {
                        let Some(pkt) = pkt else { break; };
                        // Scale write stall timeout with live QUIC RTT (4x RTT, clamped 1.5s..6s) so
                        // high-RTT P4/P5 relays never abort IDRs mid-flight in an infinite reset loop!
                        let rtt = stream_remote.quic_stats().path.rtt;
                        let write_timeout = rtt
                            .mul_f32(4.0)
                            .clamp(Duration::from_millis(1500), Duration::from_secs(6));
                        let send_res = tokio::time::timeout(
                            write_timeout,
                            stream_remote.send_video_frame_stream(
                                pkt.frame_id,
                                pkt.pts_us,
                                pkt.codec,
                                pkt.is_keyframe,
                                pkt.data,
                            ),
                        )
                        .await;
                        match send_res {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) => {
                                // Only terminate the video writer if the QUIC connection itself closed.
                                // A single-stream Stopped/Reset error should reset the GOP stream & recover!
                                if stream_remote.session().connection().close_reason().is_some() {
                                    warn!(%err, "host video stream write failed (connection closed)");
                                    break;
                                }
                                warn!(%err, "host video stream interrupted; resetting GOP stream and requesting IDR");
                                stream_remote.reset_video_stream().await;
                                while let Ok(queued) = vrx.try_recv() {
                                    if queued.is_keyframe {
                                        let _ = stream_remote
                                            .send_video_frame_stream(
                                                queued.frame_id,
                                                queued.pts_us,
                                                queued.codec,
                                                queued.is_keyframe,
                                                queued.data,
                                            )
                                            .await;
                                        break;
                                    }
                                }
                                stream_kf.store(true, Ordering::Relaxed);
                            }
                            Err(_) => {
                                warn!(
                                    timeout_ms = write_timeout.as_millis(),
                                    rtt_ms = rtt.as_millis(),
                                    "host video stream write stalled; resetting GOP stream and notifying ABR"
                                );
                                stream_stalls_tx.fetch_add(1, Ordering::Relaxed);
                                stream_remote.reset_video_stream().await;
                                // Drain stale old-GOP P-frames so the new uni-stream starts cleanly on an IDR.
                                while let Ok(queued) = vrx.try_recv() {
                                    if queued.is_keyframe {
                                        break;
                                    }
                                }
                                stream_kf.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        });

        // Async sender for reliable CursorShape bitmap updates (only fires when pointer icon changes)
        let (cur_shape_tx, mut cur_shape_rx) = mpsc::channel::<CursorShapeData>(8);
        let cur_ctrl_remote = Arc::clone(&remote);
        let mut cur_ctrl_stop = sess_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cur_ctrl_stop.changed() => {
                        if *cur_ctrl_stop.borrow() { break; }
                    }
                    shape = cur_shape_rx.recv() => {
                        let Some(sh) = shape else { break; };
                        let rle = encode_rgba_rle(&sh.rgba);
                        let _ = cur_ctrl_remote
                            .send_control(&AuthControlMsg::CursorShape {
                                shape_id: sh.shape_id,
                                width: sh.width,
                                height: sh.height,
                                hotspot_x: sh.hotspot_x,
                                hotspot_y: sh.hotspot_y,
                                rgba_rle_hex: hex::encode(rle),
                            })
                            .await;
                    }
                }
            }
        });

        // 1. DXGI -> ID3D11VideoProcessor(BT.709 NV12) -> IMFDXGIDeviceManager GPU Zero-Copy + Hardware Pointer thread
        let vid_remote = Arc::clone(&remote);
        let vid_shared = Arc::clone(&shared);
        let vid_wake = Arc::clone(&wake_ui);
        let vid_stop = sess_stop_rx.clone();
        let vid_kf = Arc::clone(&keyframe_req);
        let vid_prof = Arc::clone(&profile);
        let vid_stalls = Arc::clone(&stream_stalls);
        std::thread::spawn(move || {
            let _timer = HighResTimerGuard::new();
            let mut capturer = match ScreenCapturer::new(0) {
                Ok(c) => c,
                Err(err) => {
                    vid_shared.push_log(format!("[Capture Error] {err}"));
                    vid_wake();
                    return;
                }
            };
            let dxgi_ctx = capturer.dxgi_device_context();
            vid_shared.push_log(format!("[Capture] backend: {}", capturer.backend_name()));
            let (mut max_w, mut max_h, mut fps, mut target_kbps, mut cur_pref) = *vid_prof.lock();
            // Start conservatively on Relay (P4/P5) or high-RTT links (>250ms) so initial IDRs
            // don't immediately blow up relay queues and stall; ABR ramps back up when healthy.
            let init_is_relay = vid_remote
                .active_path()
                .map(|p| !p.priority.is_direct())
                .unwrap_or(false);
            let init_rtt_ms = vid_remote.quic_stats().path.rtt.as_secs_f64() * 1000.0;
            let mut cur_abr_kbps = if init_is_relay || init_rtt_ms > 250.0 {
                target_kbps.min(1000)
            } else {
                target_kbps
            };
            let mut encoder = AutoVideoEncoder::new(cur_pref, cur_abr_kbps, fps);
            if let Some(ref ctx) = dxgi_ctx {
                encoder.attach_dxgi_manager(ctx.clone());
            }
            let mut frame_id = 1u32;
            let mut cursor_seq = 1u32;
            let mut sent_frames = 0u32;
            let mut skipped_static = 0u32;
            let mut queue_drops = 0u32;
            let mut sent_bytes = 0usize;
            let mut pending_idr_after_drop = false;
            let mut last_idr_ts = Instant::now() - Duration::from_secs(10);
            let mut stat_ts = Instant::now();
            let mut last_sent_ts = Instant::now() - Duration::from_secs(10);
            let mut last_lost_pkts = vid_remote.quic_stats().path.lost_packets;
            let mut last_stalls = vid_stalls.load(Ordering::Relaxed);
            let mut last_logged_codec = String::new();
            let mut bgra_buf: Vec<u8> = Vec::with_capacity((max_w * max_h * 4) as usize);
            let mut last_cpu_dims: Option<(u32, u32)> = None;
            let mut last_gpu_nv12: Option<GpuNv12Frame> = None;
            let start_ts = Instant::now();

            while !*vid_stop.borrow() {
                let tick_start = Instant::now();
                let cur_prof = *vid_prof.lock();
                if cur_prof != (max_w, max_h, fps, target_kbps, cur_pref) {
                    let pref_changed = cur_prof.4 != cur_pref;
                    (max_w, max_h, fps, target_kbps, cur_pref) = cur_prof;
                    cur_abr_kbps = target_kbps;
                    if pref_changed {
                        encoder = AutoVideoEncoder::new(cur_pref, cur_abr_kbps, fps);
                        if let Some(ref ctx) = dxgi_ctx {
                            encoder.attach_dxgi_manager(ctx.clone());
                        }
                    } else {
                        encoder.set_profile(cur_abr_kbps, fps);
                    }
                }
                // Backpressure: if async video stream queue is full, skip encoding to avoid
                // IDR storms & bufferbloat, while still letting the 1s ABR controller slash bitrate!
                if vtx.capacity() == 0 {
                    queue_drops = queue_drops.saturating_add(1);
                    if stat_ts.elapsed() >= Duration::from_secs(1) {
                        let secs = stat_ts.elapsed().as_secs_f32();
                        *vid_shared.fps.lock() = sent_frames as f32 / secs;
                        *vid_shared.mbps.lock() = (sent_bytes as f32 * 8.0) / (secs * 1_000_000.0);
                        let qstats = vid_remote.quic_stats();
                        let delta_lost = qstats.path.lost_packets.saturating_sub(last_lost_pkts);
                        last_lost_pkts = qstats.path.lost_packets;
                        let cur_stalls = vid_stalls.load(Ordering::Relaxed);
                        let _delta_stalls = cur_stalls.saturating_sub(last_stalls);
                        last_stalls = cur_stalls;
                        let lowered = ((cur_abr_kbps as f32) * 0.65) as u32;
                        cur_abr_kbps = lowered.max(200);
                        encoder.set_bitrate(cur_abr_kbps);
                        let _ = delta_lost;
                        sent_frames = 0;
                        skipped_static = 0;
                        queue_drops = 0;
                        sent_bytes = 0;
                        stat_ts = Instant::now();
                        vid_wake();
                    }
                    std::thread::sleep(Duration::from_millis(12));
                    continue;
                }

                let live_rtt = vid_remote.quic_stats().path.rtt;
                let min_idr_interval = live_rtt
                    .mul_f32(2.5)
                    .clamp(Duration::from_millis(800), Duration::from_secs(3));
                let mut force_kf = vid_kf.swap(false, Ordering::Relaxed);
                if pending_idr_after_drop && last_idr_ts.elapsed() >= min_idr_interval {
                    force_kf = true;
                    pending_idr_after_drop = false;
                }
                if force_kf {
                    encoder.request_keyframe();
                    last_idr_ts = Instant::now();
                }

                let prefer_gpu = encoder.wants_gpu_nv12();
                let step = match capturer.capture_step(max_w, max_h, prefer_gpu, &mut bgra_buf) {
                    Ok(s) => s,
                    Err(err) => {
                        warn!(%err, "host screen capture error");
                        continue;
                    }
                };

                // Always transmit hardware cursor position (14-byte Datagram) & shape changes independently!
                if let Some(cur) = step.cursor {
                    if let Some(shape) = cur.shape {
                        let _ = cur_shape_tx.try_send(shape);
                    }
                    let _ = vid_remote.send_cursor_state(
                        cursor_seq,
                        cur.visible,
                        cur.x_norm,
                        cur.y_norm,
                        cur.shape_id,
                    );
                    cursor_seq = cursor_seq.wrapping_add(1);
                }

                // Encode either GPU-resident BT.709 NV12 (zero PCIe readback) or GPU-scaled BGRA fallback.
                let encoded_res = match step.frame {
                    Some(CapturedStepFrame::GpuNv12(nv12)) => {
                        let dims = (nv12.width, nv12.height);
                        let res = encoder.encode_gpu_nv12_packets(&nv12);
                        last_gpu_nv12 = Some(nv12);
                        Some((dims, res))
                    }
                    Some(CapturedStepFrame::CpuBgra { width, height }) => {
                        last_cpu_dims = Some((width, height));
                        last_gpu_nv12 = None;
                        Some(((width, height), encoder.encode_bgra_packets(width, height, &bgra_buf)))
                    }
                    None => {
                        // Static desktop pixels: skip encoding unless keyframe requested or >2s refresh elapsed.
                        let need_refresh = force_kf || last_sent_ts.elapsed() >= Duration::from_secs(2);
                        if need_refresh {
                            if prefer_gpu {
                                if let Some(ref nv12) = last_gpu_nv12 {
                                    Some(((nv12.width, nv12.height), encoder.encode_gpu_nv12_packets(nv12)))
                                } else {
                                    None
                                }
                            } else if let Some((w, h)) = last_cpu_dims {
                                if !bgra_buf.is_empty() {
                                    Some(((w, h), encoder.encode_bgra_packets(w, h, &bgra_buf)))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            skipped_static += 1;
                            None
                        }
                    }
                };

                if let Some(((w, h), res)) = encoded_res {
                    match res {
                        Ok(pkts) => {
                            let active_name = encoder.active_codec_name();
                            if !pkts.is_empty() && active_name != last_logged_codec {
                                last_logged_codec = active_name.to_string();
                                if let Some(hw_err) = encoder.last_hw_error() {
                                    vid_shared.push_log(format!(
                                        "[Encoder] {active_name} (HW fallback reason: {hw_err})"
                                    ));
                                } else {
                                    vid_shared.push_log(format!(
                                        "[Encoder] {active_name} ({w}x{h} @ {fps}fps {cur_abr_kbps}kbps)"
                                    ));
                                }
                            }
                            let mut closed = false;
                            for pkt in pkts {
                                let pts_us = start_ts.elapsed().as_micros() as u64;
                                sent_bytes += pkt.data.len();
                                let out = OutboundVideoPacket {
                                    frame_id,
                                    pts_us,
                                    codec: pkt.codec,
                                    is_keyframe: pkt.is_keyframe,
                                    data: pkt.data,
                                };
                                match vtx.try_send(out) {
                                    Ok(()) => {
                                        frame_id = frame_id.wrapping_add(1);
                                        sent_frames += 1;
                                        last_sent_ts = Instant::now();
                                    }
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        queue_drops = queue_drops.saturating_add(1);
                                        if pkt.codec == VideoCodec::H264 {
                                            // Defer a single recovery IDR until queue drains & cooldown elapses
                                            // instead of spamming IDRs every 33ms!
                                            pending_idr_after_drop = true;
                                        }
                                        break;
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        closed = true;
                                        break;
                                    }
                                }
                            }
                            if closed {
                                break;
                            }
                            if !last_logged_codec.is_empty() {
                                *vid_shared.codec_summary.lock() =
                                    format!("{} ({}x{})", active_name, w, h);
                            }
                        }
                        Err(err) => {
                            warn!(%err, "host video encode error");
                        }
                    }
                }

                if stat_ts.elapsed() >= Duration::from_secs(1) {
                    let secs = stat_ts.elapsed().as_secs_f32();
                    *vid_shared.fps.lock() = sent_frames as f32 / secs;
                    *vid_shared.mbps.lock() = (sent_bytes as f32 * 8.0) / (secs * 1_000_000.0);

                    // Congestion-, RTT-, and stall-aware AIMD adaptive bitrate controller
                    let qstats = vid_remote.quic_stats();
                    let delta_lost = qstats.path.lost_packets.saturating_sub(last_lost_pkts);
                    last_lost_pkts = qstats.path.lost_packets;
                    let cur_stalls = vid_stalls.load(Ordering::Relaxed);
                    let delta_stalls = cur_stalls.saturating_sub(last_stalls);
                    last_stalls = cur_stalls;
                    let rtt_ms = qstats.path.rtt.as_secs_f64() * 1000.0;
                    let severe_congestion = delta_stalls > 0
                        || queue_drops >= 3
                        || delta_lost > 12
                        || (rtt_ms > 350.0 && (delta_lost > 2 || queue_drops > 0));
                    if severe_congestion {
                        let factor = if delta_stalls > 0 || queue_drops >= 3 {
                            0.65
                        } else {
                            0.80
                        };
                        let lowered = ((cur_abr_kbps as f32) * factor) as u32;
                        cur_abr_kbps = lowered.max(200);
                        encoder.set_bitrate(cur_abr_kbps);
                    } else if delta_lost == 0
                        && queue_drops == 0
                        && delta_stalls == 0
                        && cur_abr_kbps < target_kbps
                    {
                        let raised = ((cur_abr_kbps as f32) * 1.10).ceil() as u32;
                        cur_abr_kbps = raised.min(target_kbps);
                        encoder.set_bitrate(cur_abr_kbps);
                    }

                    sent_frames = 0;
                    skipped_static = 0;
                    queue_drops = 0;
                    sent_bytes = 0;
                    stat_ts = Instant::now();
                    vid_wake();
                }

                let frame_dur = Duration::from_micros(1_000_000 / (fps.max(1) as u64));
                if let Some(rem) = frame_dur.checked_sub(tick_start.elapsed()) {
                    std::thread::sleep(rem);
                }
            }
            let _ = skipped_static;
            info!("host screen capture thread stopped");
        });

        // 2. Real WASAPI loopback audio capture thread
        let aud_remote = Arc::clone(&remote);
        let aud_stop = sess_stop_rx.clone();
        let aud_on = Arc::clone(&audio_on);
        std::thread::spawn(move || {
            let _timer = HighResTimerGuard::new();
            let Ok(mut cap) = AudioCapturer::new() else {
                return;
            };
            if !cap.is_active() {
                return;
            }
            let start = Instant::now();
            let mut seq = 1u32;
            while !*aud_stop.borrow() {
                if aud_on.load(Ordering::Relaxed) {
                    for pkt in cap.poll_packets() {
                        let pts_us = start.elapsed().as_micros() as u64;
                        if aud_remote
                            .send_audio_frame(
                                seq,
                                pts_us,
                                pkt.codec,
                                pkt.channels,
                                pkt.sample_rate_khz,
                                pkt.payload,
                            )
                            .is_err()
                        {
                            return;
                        }
                        seq = seq.wrapping_add(1);
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        // 3. Real Win32 SendInput mouse move & keyboard/button/wheel injection
        let injector = Arc::new(SystemInputInjector::new());
        let inj_mouse = Arc::clone(&injector);
        tokio::spawn(async move {
            while let Some(mv) = channels.mouse_move_rx.recv().await {
                let _ = inj_mouse.inject_mouse_move(mv);
            }
        });
        let inj_key = Arc::clone(&injector);
        tokio::spawn(async move {
            while let Some(ev) = channels.input_rx.recv().await {
                let _ = inj_key.inject_reliable_input(ev);
            }
        });

        // 4. Bidirectional real system clipboard sync
        let clip_state = Arc::new(Mutex::new(SystemClipboard::new()));
        let clip_rx_state = Arc::clone(&clip_state);
        let clip_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Some(msg) = channels.clipboard_rx.recv().await {
                if clip_rx_state.lock().apply_remote(&msg).is_ok() {
                    clip_shared.push_log(format!(
                        "[Clipboard] applied {} bytes from Client",
                        msg.data.len()
                    ));
                }
            }
        });
        let clip_remote = Arc::clone(&remote);
        let mut clip_stop = sess_stop_rx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(350));
            loop {
                tokio::select! {
                    _ = clip_stop.changed() => { if *clip_stop.borrow() { break; } }
                    _ = interval.tick() => {
                        let changed = clip_state.lock().poll_local_change();
                        if let Some(msg) = changed {
                            let _ = clip_remote.send_clipboard(&msg).await;
                        }
                    }
                }
            }
        });

        // 5. File receiver -> download_dir
        let dl_dir = params.download_dir.clone();
        let file_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Some(incoming) = channels.incoming_files_rx.recv().await {
                let Some(safe_name) = incoming.safe_file_name() else {
                    let _ = incoming.reject("unsafe file name").await;
                    continue;
                };
                let dest = dl_dir.join(&safe_name);
                file_shared.push_log(format!(
                    "[File RX] receiving '{}' ({} bytes)...",
                    safe_name, incoming.total_size
                ));
                match incoming.accept_to_path(&dest, 0).await {
                    Ok(sum) => file_shared.push_log(format!(
                        "[File RX] saved {} ({} bytes, sha256={})",
                        dest.display(),
                        sum.total_bytes,
                        &hex::encode(sum.sha256)[..16]
                    )),
                    Err(err) => file_shared.push_log(format!("[File RX Error] {err}")),
                }
            }
        });

        // 6. Control stream + path telemetry loop until client disconnects or host stops
        let mut path_tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let _ = sess_stop_tx.send(true);
                        remote.close();
                        node.shutdown();
                        return Ok(());
                    }
                }
                _ = path_tick.tick() => {
                    if let Some(p) = remote.active_path() {
                        *shared.active_path_summary.lock() =
                            format!("{} ({:?})", p.priority.short_code(), p.route);
                        *shared.rtt_ms.lock() = p.rtt_ms;
                    }
                    wake_ui();
                }
                ctrl = channels.control_rx.recv() => {
                    match ctrl {
                        Some(AuthControlMsg::RequestKeyframe) => {
                            keyframe_req.store(true, Ordering::Relaxed);
                        }
                        Some(AuthControlMsg::SetVideoProfile { width, height, fps, bitrate_kbps, codec }) => {
                            let new_pref = match codec {
                                VideoCodec::Jpeg => VideoEncoderPreference::AdaptiveJpeg,
                                _ => VideoEncoderPreference::Auto,
                            };
                            *profile.lock() = (width as u32, height as u32, fps.max(5), bitrate_kbps.max(300), new_pref);
                            shared.push_log(format!(
                                "[Profile] updated to {}x{} @ {}fps {}kbps ({codec:?})",
                                width, height, fps, bitrate_kbps
                            ));
                            wake_ui();
                        }
                        Some(AuthControlMsg::SetAudioEnabled { enabled }) => {
                            audio_on.store(enabled, Ordering::Relaxed);
                        }
                        Some(AuthControlMsg::Disconnect { reason }) => {
                            shared.push_log(format!("[Control] peer disconnected: {reason}"));
                            break;
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
            }
        }

        let _ = sess_stop_tx.send(true);
        remote.close();
        shared.connected.store(false, Ordering::SeqCst);
        shared.set_status(format!(
            "Client disconnected — Host '{}' waiting for next session...",
            node.peer_id()
        ));
        wake_ui();
    }

    node.shutdown();
    Ok(())
}
