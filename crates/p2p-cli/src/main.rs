use anyhow::Result;
use bytes::Bytes;
use clap::{Parser, Subcommand};
use p2p_core::{NodeConfig, P2pNode, PathEvent, RemoteSession};
use p2p_media::{
    AudioCapturer, AutoVideoEncoder, CapturedStepFrame, GpuNv12Frame, HighResTimerGuard,
    ScreenCapturer, SystemClipboard, SystemInputInjector, VideoEncoderPreference,
};
use p2p_proto::app::{
    AudioCodec, AuthControlMsg, ClipboardMime, ClipboardSyncMsg, MouseButton, MouseMoveMode,
    PermissionBits, ReliableInputEvent, VideoCodec,
};
use p2p_proto::crypto::CertFingerprint;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "p2p-cli",
    about = "P2Premote pure-Rust TLS 1.3 QUIC P2P CLI diagnostic tool"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run as Host (Responder): register with signaling server and accept authenticated QUIC sessions.
    Host {
        #[arg(long)]
        peer_id: String,
        #[arg(long)]
        signal: SocketAddr,
        #[arg(long)]
        probe_v4: Option<SocketAddr>,
        #[arg(long)]
        probe_v6: Option<SocketAddr>,
        #[arg(long)]
        server_fp: Option<String>,
        /// Access secret required by remote clients on AuthControl stream.
        #[arg(long, default_value = "p2premote-dev-secret")]
        secret: String,
        /// Optional directory to save incoming transferred files.
        #[arg(long)]
        download_dir: Option<PathBuf>,
        /// Enable real desktop capture (DXGI/GDI + HW H.264/JPEG), WASAPI audio, SendInput, and OS clipboard sync.
        #[arg(long, default_value_t = false)]
        real: bool,
    },
    /// Run as Client (Initiator): connect via P0..P5 parallel probing and verify TLS 1.3 + all 8 QUIC channels.
    Connect {
        #[arg(long)]
        peer_id: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        signal: SocketAddr,
        #[arg(long)]
        probe_v4: Option<SocketAddr>,
        #[arg(long)]
        probe_v6: Option<SocketAddr>,
        #[arg(long)]
        server_fp: Option<String>,
        /// Access secret matching the Host's --secret.
        #[arg(long, default_value = "p2premote-dev-secret")]
        secret: String,
        #[arg(long, default_value_t = 5)]
        pings: usize,
        /// Optional local file path to transfer to the Host over StreamKind::FileTransfer.
        #[arg(long)]
        send_file: Option<PathBuf>,
    },
}

fn build_cfg(
    peer_id: String,
    signal: SocketAddr,
    probe_v4: Option<SocketAddr>,
    probe_v6: Option<SocketAddr>,
    server_fp: Option<String>,
) -> Result<NodeConfig> {
    let mut cfg = NodeConfig::new(peer_id, signal);
    cfg.probe_v4_addr = probe_v4;
    cfg.probe_v6_addr = probe_v6;
    if let Some(fp) = server_fp {
        cfg.server_cert_fp = Some(CertFingerprint::from_hex(&fp)?);
    }
    Ok(cfg)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Command::Host {
            peer_id,
            signal,
            probe_v4,
            probe_v6,
            server_fp,
            secret,
            download_dir,
            real,
        } => {
            let cfg = build_cfg(peer_id, signal, probe_v4, probe_v6, server_fp)?;
            let node = P2pNode::start(cfg).await?;
            println!(
                "Host '{}' online | local_v4={} | cert_fp={}",
                node.peer_id(),
                node.local_v4_addr(),
                node.cert_fingerprint()
            );
            println!("Waiting for incoming TLS 1.3 P2P QUIC sessions...");

            loop {
                let raw_session = node.accept().await?;
                let tls = raw_session.tls_info();
                println!(
                    "Accepted QUIC session {:?} from '{}' | {} alpn={:?} peer_fp={:?}",
                    raw_session.session_id(),
                    raw_session.peer_id(),
                    tls.tls_version,
                    tls.alpn,
                    tls.peer_cert_fp
                );

                let sec = secret.clone();
                let dl_dir = download_dir.clone();
                tokio::spawn(async move {
                    let (remote, mut channels) = match RemoteSession::accept_host(
                        raw_session,
                        &sec,
                        PermissionBits::ALL,
                    )
                    .await
                    {
                        Ok(pair) => pair,
                        Err(err) => {
                            eprintln!("  [AUTH REJECTED] {err}");
                            return;
                        }
                    };
                    let remote = std::sync::Arc::new(remote);
                    println!(
                        "  [AUTH OK] client={:?} perms={:?} active_path={:?}",
                        remote.remote_client_name(),
                        remote.granted_permissions(),
                        remote.active_path()
                    );

                    // Path switch observer
                    let mut events = remote.subscribe_path_events();
                    tokio::spawn(async move {
                        while let Ok(evt) = events.recv().await {
                            if let PathEvent::Switched {
                                from, to, rtt_ms, ..
                            } = evt
                            {
                                println!("  [PATH SWITCH] {from:?} -> {to:?} (rtt={rtt_ms:?} ms)");
                            }
                        }
                    });

                    if real {
                        println!("  [REAL HOST] Starting DXGI/GDI capture + HW H.264/JPEG + WASAPI audio + SendInput + OS clipboard");
                        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
                        let keyframe_req = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
                        let audio_on = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
                        let profile = std::sync::Arc::new(parking_lot::Mutex::new((
                            1280u32,
                            720u32,
                            30u8,
                            4000u32,
                            VideoEncoderPreference::Auto,
                        )));

                        // Video capture + encode loop (fused BGRA downscale + reliable per-GOP VideoStream)
                        let (vtx, mut vrx) = tokio::sync::mpsc::channel::<(u32, u64, VideoCodec, bool, Bytes)>(4);
                        let stream_remote = std::sync::Arc::clone(&remote);
                        let mut stream_stop = stop_rx.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = stream_stop.changed() => {
                                        if *stream_stop.borrow() { break; }
                                    }
                                    item = vrx.recv() => {
                                        let Some((fid, pts, codec, kf, data)) = item else { break; };
                                        if stream_remote
                                            .send_video_frame_stream(fid, pts, codec, kf, &data)
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                        });

                        let vid_stop = stop_rx.clone();
                        let vid_kf = std::sync::Arc::clone(&keyframe_req);
                        let vid_prof = std::sync::Arc::clone(&profile);
                        let cur_remote = std::sync::Arc::clone(&remote);
                        std::thread::spawn(move || {
                            let _timer = HighResTimerGuard::new();
                            let Ok(mut cap) = ScreenCapturer::new(0) else {
                                eprintln!("  [REAL HOST] ScreenCapturer init failed");
                                return;
                            };
                            let dxgi_ctx = cap.dxgi_device_context();
                            println!("  [REAL HOST] Capture backend: {}", cap.backend_name());
                            let (mut mw, mut mh, mut fps, mut kbps, mut pref) = *vid_prof.lock();
                            let mut enc = AutoVideoEncoder::new(pref, kbps, fps);
                            if let Some(ref ctx) = dxgi_ctx {
                                enc.attach_dxgi_manager(ctx.clone());
                            }
                            let mut fid = 1u32;
                            let mut cur_seq = 1u32;
                            let mut bgra = Vec::new();
                            let mut last_dims: Option<(u32, u32)> = None;
                            let mut last_gpu: Option<GpuNv12Frame> = None;
                            let mut last_sent = Instant::now() - Duration::from_secs(10);
                            let start = Instant::now();
                            while !*vid_stop.borrow() {
                                let t0 = Instant::now();
                                let cur = *vid_prof.lock();
                                if cur != (mw, mh, fps, kbps, pref) {
                                    let changed = cur.4 != pref;
                                    (mw, mh, fps, kbps, pref) = cur;
                                    if changed {
                                        enc = AutoVideoEncoder::new(pref, kbps, fps);
                                        if let Some(ref ctx) = dxgi_ctx {
                                            enc.attach_dxgi_manager(ctx.clone());
                                        }
                                    } else {
                                        enc.set_profile(kbps, fps);
                                    }
                                }
                                let force_kf = vid_kf.swap(false, std::sync::atomic::Ordering::Relaxed);
                                if force_kf {
                                    enc.request_keyframe();
                                }
                                if vtx.capacity() == 0 {
                                    std::thread::sleep(Duration::from_millis(4));
                                    continue;
                                }
                                let prefer_gpu = enc.wants_gpu_nv12();
                                let Ok(step) = cap.capture_step(mw, mh, prefer_gpu, &mut bgra) else {
                                    continue;
                                };
                                if let Some(cur_u) = step.cursor {
                                    let _ = cur_remote.send_cursor_state(
                                        cur_seq,
                                        cur_u.visible,
                                        cur_u.x_norm,
                                        cur_u.y_norm,
                                        cur_u.shape_id,
                                    );
                                    cur_seq = cur_seq.wrapping_add(1);
                                }
                                let enc_res = match step.frame {
                                    Some(CapturedStepFrame::GpuNv12(nv12)) => {
                                        let r = enc.encode_gpu_nv12_packets(&nv12);
                                        last_gpu = Some(nv12);
                                        Some(r)
                                    }
                                    Some(CapturedStepFrame::CpuBgra { width, height }) => {
                                        last_dims = Some((width, height));
                                        last_gpu = None;
                                        Some(enc.encode_bgra_packets(width, height, &bgra))
                                    }
                                    None if force_kf || last_sent.elapsed() >= Duration::from_secs(2) => {
                                        if prefer_gpu {
                                            last_gpu.as_ref().map(|g| enc.encode_gpu_nv12_packets(g))
                                        } else {
                                            last_dims
                                                .filter(|_| !bgra.is_empty())
                                                .map(|(w, h)| enc.encode_bgra_packets(w, h, &bgra))
                                        }
                                    }
                                    None => None,
                                };
                                if let Some(Ok(pkts)) = enc_res {
                                    let mut closed = false;
                                    for pkt in pkts {
                                        match vtx.try_send((
                                            fid,
                                            start.elapsed().as_micros() as u64,
                                            pkt.codec,
                                            pkt.is_keyframe,
                                            pkt.data,
                                        )) {
                                            Ok(()) => {
                                                fid = fid.wrapping_add(1);
                                                last_sent = Instant::now();
                                            }
                                            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                                if pkt.codec == VideoCodec::H264 {
                                                    enc.request_keyframe();
                                                }
                                                break;
                                            }
                                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                                closed = true;
                                                break;
                                            }
                                        }
                                    }
                                    if closed {
                                        break;
                                    }
                                }
                                let dur = Duration::from_micros(1_000_000 / (fps.max(1) as u64));
                                if let Some(rem) = dur.checked_sub(t0.elapsed()) {
                                    std::thread::sleep(rem);
                                }
                            }
                        });

                        // WASAPI loopback audio loop
                        let aud_remote = std::sync::Arc::clone(&remote);
                        let aud_stop = stop_rx.clone();
                        let aud_flag = std::sync::Arc::clone(&audio_on);
                        std::thread::spawn(move || {
                            let Ok(mut cap) = AudioCapturer::new() else { return; };
                            if !cap.is_active() { return; }
                            let start = Instant::now();
                            let mut seq = 1u32;
                            while !*aud_stop.borrow() {
                                if aud_flag.load(std::sync::atomic::Ordering::Relaxed) {
                                    for pkt in cap.poll_packets() {
                                        if aud_remote
                                            .send_audio_frame(
                                                seq,
                                                start.elapsed().as_micros() as u64,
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

                        // Real mouse & keyboard injection
                        let injector = std::sync::Arc::new(SystemInputInjector::new());
                        let inj_m = std::sync::Arc::clone(&injector);
                        tokio::spawn(async move {
                            while let Some(mv) = channels.mouse_move_rx.recv().await {
                                let _ = inj_m.inject_mouse_move(mv);
                            }
                        });
                        let inj_k = std::sync::Arc::clone(&injector);
                        tokio::spawn(async move {
                            while let Some(ev) = channels.input_rx.recv().await {
                                let _ = inj_k.inject_reliable_input(ev);
                            }
                        });

                        // Real bidirectional OS clipboard sync
                        let clip_state = std::sync::Arc::new(parking_lot::Mutex::new(SystemClipboard::new()));
                        let clip_rx = std::sync::Arc::clone(&clip_state);
                        tokio::spawn(async move {
                            while let Some(clip) = channels.clipboard_rx.recv().await {
                                let _ = clip_rx.lock().apply_remote(&clip);
                            }
                        });
                        let clip_remote = std::sync::Arc::clone(&remote);
                        let mut clip_stop = stop_rx;
                        tokio::spawn(async move {
                            let mut tick = tokio::time::interval(Duration::from_millis(350));
                            loop {
                                tokio::select! {
                                    _ = clip_stop.changed() => { if *clip_stop.borrow() { break; } }
                                    _ = tick.tick() => {
                                        let chg = clip_state.lock().poll_local_change();
                                        if let Some(msg) = chg {
                                            let _ = clip_remote.send_clipboard(&msg).await;
                                        }
                                    }
                                }
                            }
                        });

                        // Control channel loop
                        tokio::spawn(async move {
                            while let Some(msg) = channels.control_rx.recv().await {
                                println!("  [CONTROL RX] {msg:?}");
                                match msg {
                                    AuthControlMsg::RequestKeyframe => {
                                        keyframe_req.store(true, std::sync::atomic::Ordering::Relaxed);
                                    }
                                    AuthControlMsg::SetVideoProfile { width, height, fps, bitrate_kbps, codec } => {
                                        let p = match codec {
                                            VideoCodec::Jpeg => VideoEncoderPreference::AdaptiveJpeg,
                                            _ => VideoEncoderPreference::Auto,
                                        };
                                        *profile.lock() = (width as u32, height as u32, fps.max(5), bitrate_kbps.max(300), p);
                                    }
                                    AuthControlMsg::SetAudioEnabled { enabled } => {
                                        audio_on.store(enabled, std::sync::atomic::Ordering::Relaxed);
                                    }
                                    AuthControlMsg::Disconnect { .. } => break,
                                    _ => {}
                                }
                            }
                            let _ = stop_tx.send(true);
                        });
                    } else {
                        // Diagnostic mode: responds to RequestKeyframe with synthetic frames and logs all events
                        let remote_ctrl = std::sync::Arc::clone(&remote);
                        tokio::spawn(async move {
                            while let Some(msg) = channels.control_rx.recv().await {
                                println!("  [CONTROL RX] {msg:?}");
                                if matches!(msg, AuthControlMsg::RequestKeyframe) {
                                    let fake_frame = vec![0x67u8; 4096];
                                    let _ = remote_ctrl.send_video_frame(
                                        1,
                                        1_000,
                                        VideoCodec::H264,
                                        true,
                                        &fake_frame,
                                    );
                                    let _ = remote_ctrl.send_audio_frame(
                                        1,
                                        1_000,
                                        AudioCodec::Opus,
                                        2,
                                        48,
                                        Bytes::from_static(b"opus-realtime-audio-packet"),
                                    );
                                }
                            }
                        });

                        // MouseMove datagram logger
                        tokio::spawn(async move {
                            while let Some(mv) = channels.mouse_move_rx.recv().await {
                                println!("  [DGRAM MOUSE MOVE] {mv:?}");
                            }
                        });

                        // Reliable input logger
                        tokio::spawn(async move {
                            while let Some(ev) = channels.input_rx.recv().await {
                                println!("  [STREAM INPUT] {ev:?}");
                            }
                        });

                        // Clipboard sync echo
                        let remote_clip = std::sync::Arc::clone(&remote);
                        tokio::spawn(async move {
                            while let Some(clip) = channels.clipboard_rx.recv().await {
                                println!(
                                    "  [STREAM CLIPBOARD] rev={} mime={:?} bytes={}",
                                    clip.revision,
                                    clip.mime,
                                    clip.data.len()
                                );
                                let reply = ClipboardSyncMsg::new(
                                    clip.revision + 1,
                                    ClipboardMime::TextUtf8,
                                    format!("host-ack:{}", String::from_utf8_lossy(&clip.data)),
                                );
                                let _ = remote_clip.send_clipboard(&reply).await;
                            }
                        });
                    }

                    // File transfer receiver
                    tokio::spawn(async move {
                        while let Some(incoming) = channels.incoming_files_rx.recv().await {
                            println!(
                                "  [STREAM FILE OFFER] id={} name='{}' size={}",
                                incoming.transfer_id, incoming.file_name, incoming.total_size
                            );
                            if let Some(ref dir) = dl_dir {
                                let Some(safe_name) = incoming.safe_file_name() else {
                                    eprintln!(
                                        "  [STREAM FILE REJECT] unsafe filename '{}'",
                                        incoming.file_name
                                    );
                                    let _ = incoming.reject("unsafe file name").await;
                                    continue;
                                };
                                let dest = dir.join(safe_name);
                                match incoming.accept_to_path(&dest, 0).await {
                                    Ok(sum) => println!(
                                        "  [STREAM FILE SAVED] {} ({} bytes, sha256={})",
                                        dest.display(),
                                        sum.total_bytes,
                                        hex::encode(sum.sha256)
                                    ),
                                    Err(err) => eprintln!("  [STREAM FILE ERR] {err}"),
                                }
                            } else {
                                match incoming.accept_to_bytes().await {
                                    Ok(rx) => println!(
                                        "  [STREAM FILE VERIFIED] '{}' ({} bytes, sha256={})",
                                        rx.summary.file_name,
                                        rx.summary.total_bytes,
                                        hex::encode(rx.summary.sha256)
                                    ),
                                    Err(err) => eprintln!("  [STREAM FILE ERR] {err}"),
                                }
                            }
                        }
                    });
                });
            }
        }
        Command::Connect {
            peer_id,
            target,
            signal,
            probe_v4,
            probe_v6,
            server_fp,
            secret,
            pings,
            send_file,
        } => {
            let cfg = build_cfg(peer_id.clone(), signal, probe_v4, probe_v6, server_fp)?;
            let node = P2pNode::start(cfg).await?;
            let t0 = Instant::now();
            let raw_session = node.connect(&target).await?;
            let elapsed = t0.elapsed();
            let tls = raw_session.tls_info();

            println!(
                "Connected to '{}' in {:.1} ms | session={:?}",
                target,
                elapsed.as_secs_f64() * 1000.0,
                raw_session.session_id()
            );
            println!(
                "Security: {} | ALPN={:?} | PeerCertFP={:?}",
                tls.tls_version, tls.alpn, tls.peer_cert_fp
            );
            if let Some(ap) = raw_session.active_path() {
                println!(
                    "Active Path: {} ({:?}) rtt={:?} ms",
                    ap.priority.short_code(),
                    ap.route,
                    ap.rtt_ms
                );
            }

            // 1. AuthControl handshake over QUIC Stream
            let (remote, mut channels) = RemoteSession::connect_client(
                raw_session,
                peer_id,
                &secret,
                PermissionBits::ALL,
            )
            .await?;
            println!(
                "[Stream:AuthControl] Authenticated | granted_permissions={:?}",
                remote.granted_permissions()
            );

            // 2. Request video keyframe & audio from Host -> verify QUIC Datagram Video + Audio
            remote.send_control(&AuthControlMsg::RequestKeyframe).await?;
            let video = tokio::time::timeout(Duration::from_secs(3), channels.video_rx.recv())
                .await?
                .ok_or_else(|| anyhow::anyhow!("video channel closed"))?;
            let audio = tokio::time::timeout(Duration::from_secs(3), channels.audio_rx.recv())
                .await?
                .ok_or_else(|| anyhow::anyhow!("audio channel closed"))?;
            println!(
                "[Datagram:Video] frame={} codec={:?} keyframe={} chunks={} bytes={}",
                video.frame_id,
                video.codec,
                video.is_keyframe,
                video.chunk_count,
                video.payload.len()
            );
            println!(
                "[Datagram:Audio] seq={} codec={:?} {}ch {}kHz bytes={}",
                audio.seq,
                audio.codec,
                audio.channels,
                audio.sample_rate_khz,
                audio.payload.len()
            );

            // 3. MouseMove QUIC Datagram
            remote.send_mouse_move(1, MouseMoveMode::AbsoluteNormalized, 0, 32768, 16384)?;
            println!("[Datagram:MouseMove] sent seq=1 (32768, 16384)");

            // 4. NetProbe QUIC Datagram
            for i in 0..pings {
                let res = remote.probe_network(64, Duration::from_secs(2)).await?;
                println!(
                    "[Datagram:NetProbe #{i}] probe_id={} bytes={} RTT={:.2} ms | active={:?}",
                    res.probe_id,
                    res.payload_bytes,
                    res.rtt.as_secs_f64() * 1000.0,
                    remote.active_path().map(|p| p.priority)
                );
                tokio::time::sleep(Duration::from_millis(80)).await;
            }

            // 5. Reliable Keyboard & Mouse Button QUIC Stream
            remote
                .send_input(ReliableInputEvent::Key {
                    seq: 1,
                    scancode: 0x1E,
                    keycode: 65,
                    pressed: true,
                    modifiers: 0,
                })
                .await?;
            remote
                .send_input(ReliableInputEvent::MouseButton {
                    seq: 2,
                    button: MouseButton::Left,
                    pressed: true,
                    display_id: 0,
                    x_norm: 32768,
                    y_norm: 16384,
                })
                .await?;
            println!("[Stream:InputReliable] sent Key + MouseButton events");

            // 6. ClipboardSync QUIC Stream
            remote
                .send_clipboard(&ClipboardSyncMsg::new(
                    1,
                    ClipboardMime::TextUtf8,
                    "hello-from-p2p-cli",
                ))
                .await?;
            let clip_reply =
                tokio::time::timeout(Duration::from_secs(3), channels.clipboard_rx.recv())
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("clipboard channel closed"))?;
            println!(
                "[Stream:ClipboardSync] echo rev={} text='{}'",
                clip_reply.revision,
                String::from_utf8_lossy(&clip_reply.data)
            );

            // 7. FileTransfer QUIC Stream
            let file_summary = if let Some(path) = send_file {
                remote.send_file_path(&path).await?
            } else {
                let sample = vec![0x5Au8; 64 * 1024];
                remote.send_file_bytes("diag-sample.bin", &sample).await?
            };
            println!(
                "[Stream:FileTransfer] '{}' verified ({} bytes, sha256={})",
                file_summary.file_name,
                file_summary.total_bytes,
                hex::encode(file_summary.sha256)
            );

            println!("
All candidate paths:");
            for p in remote.all_paths() {
                println!(
                    "  [#{:2}] {} {:?} state={:?} rtt={:?}ms tx={} rx={}",
                    p.path_id,
                    p.priority.short_code(),
                    p.route,
                    p.state,
                    p.rtt_ms,
                    p.tx_packets,
                    p.rx_packets
                );
            }
            remote.close();
            node.shutdown();
        }
    }
    Ok(())
}
