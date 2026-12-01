use anyhow::{Context, Result};
use p2p_core::{NodeConfig, P2pNode, RemoteSession};
use p2p_media::{
    AudioCapturer, AudioPlayer, AutoVideoDecoder, AutoVideoEncoder, DecodedVideoFrame,
    ScreenCapturer, SystemClipboard, SystemInputInjector, VideoEncoderPreference,
};
use p2p_proto::app::{
    AuthControlMsg, MouseMoveMode, PermissionBits, ReliableInputEvent, VideoCodec,
};
use p2p_proto::crypto::CertFingerprint;
use parking_lot::Mutex;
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
    pub latest_frame: Mutex<Option<DecodedVideoFrame>>,
    pub frame_generation: AtomicU64,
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
            latest_frame: Mutex::new(None),
            frame_generation: AtomicU64::new(0),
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

/// Launches the async P2P Client or Host session on a dedicated background Tokio runtime thread.
pub fn spawn_session_worker(
    params: SessionParams,
    shared: Arc<SharedSessionState>,
) -> WorkerHandle {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    shared.running.store(true, Ordering::SeqCst);
    shared.connected.store(false, Ordering::SeqCst);
    shared
        .audio_enabled
        .store(params.audio_enabled, Ordering::SeqCst);
    *shared.latest_frame.lock() = None;
    shared.set_status(match params.mode {
        AppMode::Client => format!("Connecting to '{}' via {}...", params.target_peer_id, params.signal_addr),
        AppMode::Host => format!("Starting Host '{}' on {}...", params.peer_id, params.signal_addr),
    });

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                shared.set_status(format!("Failed to start Tokio runtime: {err}"));
                shared.running.store(false, Ordering::SeqCst);
                return;
            }
        };

        rt.block_on(async move {
            let res = match params.mode {
                AppMode::Client => run_client(params, Arc::clone(&shared), cmd_rx, shutdown_rx).await,
                AppMode::Host => run_host(params, Arc::clone(&shared), shutdown_rx).await,
            };
            if let Err(err) = res {
                shared.set_status(format!("Session ended with error: {err:#}"));
            } else {
                shared.set_status("Disconnected");
            }
            shared.connected.store(false, Ordering::SeqCst);
            shared.running.store(false, Ordering::SeqCst);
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
    mut cmd_rx: mpsc::UnboundedReceiver<UiToWorkerCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let cfg = build_node_cfg(&params)?;
    let node = P2pNode::start(cfg).await?;
    shared.push_log(format!(
        "Registered as '{}' | cert_fp={}",
        node.peer_id(),
        node.cert_fingerprint()
    ));

    let raw = node.connect(params.target_peer_id.trim()).await?;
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

    // 1. Video decode task (dedicated blocking thread to keep Tokio runtime responsive)
    let (vid_tx, mut vid_rx) = mpsc::channel(4);
    let shared_vid = Arc::clone(&shared);
    tokio::spawn(async move {
        while let Some(frame) = channels.video_rx.recv().await {
            // Drop stale queued frames if decoder is busy
            let _ = vid_tx.try_send(frame);
        }
    });
    std::thread::spawn(move || {
        let mut decoder = AutoVideoDecoder::new();
        let mut frames_in_sec = 0u32;
        let mut bytes_in_sec = 0usize;
        let mut last_stat = Instant::now();

        while let Some(vframe) = vid_rx.blocking_recv() {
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
            match decoder.decode(vframe.codec, &vframe.payload) {
                Ok(Some(decoded)) => {
                    *shared_vid.codec_summary.lock() =
                        format!("{} ({}x{})", codec_label, decoded.width, decoded.height);
                    *shared_vid.latest_frame.lock() = Some(decoded);
                    shared_vid.frame_generation.fetch_add(1, Ordering::Release);
                    frames_in_sec += 1;
                }
                Ok(None) => {}
                Err(err) => {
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
            }
        }
    });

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

    // 5. Periodic NetProbe + active path telemetry updater
    let probe_remote = Arc::clone(&remote);
    let shared_probe = Arc::clone(&shared);
    let mut probe_shut = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = probe_shut.changed() => { if *probe_shut.borrow() { break; } }
                _ = interval.tick() => {
                    if let Some(p) = probe_remote.active_path() {
                        *shared_probe.active_path_summary.lock() = format!(
                            "{} ({:?})",
                            p.priority.short_code(),
                            p.route
                        );
                    }
                    if let Ok(res) = probe_remote.probe_network(32, Duration::from_secs(2)).await {
                        *shared_probe.rtt_ms.lock() = Some(res.rtt.as_secs_f64() * 1000.0);
                    }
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

    remote.close();
    node.shutdown();
    Ok(())
}

async fn run_host(
    params: SessionParams,
    shared: Arc<SharedSessionState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let cfg = build_node_cfg(&params)?;
    let node = P2pNode::start(cfg).await?;
    *shared.tls_summary.lock() = format!(
        "TLSv1.3 | HostID={} | CertFP={}",
        node.peer_id(),
        &node.cert_fingerprint().to_hex()[..16]
    );
    shared.set_status(format!(
        "Host '{}' online — waiting for remote controller...",
        node.peer_id()
    ));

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

        let (remote, mut channels) =
            match RemoteSession::accept_host(raw_session, &params.secret, PermissionBits::ALL).await
            {
                Ok(pair) => pair,
                Err(err) => {
                    shared.push_log(format!("[AUTH REJECT] {err}"));
                    continue;
                }
            };

        let remote = Arc::new(remote);
        shared.connected.store(true, Ordering::SeqCst);
        shared.set_status(format!(
            "Hosting remote session for '{}'",
            remote.remote_client_name().unwrap_or(&peer_name)
        ));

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

        // 1. Real DXGI/GDI screen capture + Hardware H.264 / Adaptive JPEG encoder thread
        let vid_remote = Arc::clone(&remote);
        let vid_shared = Arc::clone(&shared);
        let vid_stop = sess_stop_rx.clone();
        let vid_kf = Arc::clone(&keyframe_req);
        let vid_prof = Arc::clone(&profile);
        std::thread::spawn(move || {
            let mut capturer = match ScreenCapturer::new(0) {
                Ok(c) => c,
                Err(err) => {
                    vid_shared.push_log(format!("[Capture Error] {err}"));
                    return;
                }
            };
            vid_shared.push_log(format!("[Capture] backend: {}", capturer.backend_name()));
            let (mut max_w, mut max_h, mut fps, mut kbps, mut cur_pref) = *vid_prof.lock();
            let mut encoder = AutoVideoEncoder::new(cur_pref, kbps, fps);
            let mut frame_id = 1u32;
            let mut sent_frames = 0u32;
            let mut sent_bytes = 0usize;
            let mut stat_ts = Instant::now();
            let start_ts = Instant::now();

            while !*vid_stop.borrow() {
                let tick_start = Instant::now();
                let cur_prof = *vid_prof.lock();
                if cur_prof != (max_w, max_h, fps, kbps, cur_pref) {
                    let pref_changed = cur_prof.4 != cur_pref;
                    (max_w, max_h, fps, kbps, cur_pref) = cur_prof;
                    if pref_changed {
                        encoder = AutoVideoEncoder::new(cur_pref, kbps, fps);
                    } else {
                        encoder.set_profile(kbps, fps);
                    }
                }
                if vid_kf.swap(false, Ordering::Relaxed) {
                    encoder.request_keyframe();
                }

                if let Ok(Some(raw_frame)) = capturer.capture_frame() {
                    let scaled = raw_frame.downscale_if_needed(max_w, max_h);
                    match encoder.encode(&scaled) {
                        Ok(Some(pkt)) => {
                            let pts_us = start_ts.elapsed().as_micros() as u64;
                            sent_bytes += pkt.data.len();
                            if vid_remote
                                .send_video_frame(
                                    frame_id,
                                    pts_us,
                                    pkt.codec,
                                    pkt.is_keyframe,
                                    &pkt.data,
                                )
                                .is_err()
                            {
                                break;
                            }
                            frame_id = frame_id.wrapping_add(1);
                            sent_frames += 1;
                            *vid_shared.codec_summary.lock() = format!(
                                "{} ({}x{})",
                                encoder.active_codec_name(),
                                scaled.width,
                                scaled.height
                            );
                        }
                        Ok(None) => {}
                        Err(err) => {
                            warn!(%err, "host video encode error");
                        }
                    }
                }

                if stat_ts.elapsed() >= Duration::from_secs(1) {
                    let secs = stat_ts.elapsed().as_secs_f32();
                    *vid_shared.fps.lock() = sent_frames as f32 / secs;
                    *vid_shared.mbps.lock() = (sent_bytes as f32 * 8.0) / (secs * 1_000_000.0);
                    sent_frames = 0;
                    sent_bytes = 0;
                    stat_ts = Instant::now();
                }

                let frame_dur = Duration::from_millis((1000 / (fps.max(1) as u64)).max(16));
                if let Some(rem) = frame_dur.checked_sub(tick_start.elapsed()) {
                    std::thread::sleep(rem);
                }
            }
            info!("host screen capture thread stopped");
        });

        // 2. Real WASAPI loopback audio capture thread
        let aud_remote = Arc::clone(&remote);
        let aud_stop = sess_stop_rx.clone();
        let aud_on = Arc::clone(&audio_on);
        std::thread::spawn(move || {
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
    }

    node.shutdown();
    Ok(())
}
