use bytes::Bytes;
use p2p_core::sim::{fake_lan_addr, new_fault_controls, NatProfile, SimNatTransport};
use p2p_core::{NodeConfig, P2pNode, RemoteSession, VideoFrameAssembler};
use p2p_proto::app::{
    encode_video_stream_frame_header, encode_video_stream_header, write_stream_kind, AudioCodec,
    AuthControlMsg, ClipboardMime, ClipboardSyncMsg, MouseButton, MouseMoveMode, PermissionBits,
    ReliableInputEvent, StreamKind, VideoCodec, STREAM_PRIORITY_AUTH_CONTROL,
    STREAM_PRIORITY_CLIPBOARD, STREAM_PRIORITY_INPUT_RELIABLE, STREAM_PRIORITY_VIDEO_ACTIVE,
    VIDEO_FLAG_KEYFRAME, VIDEO_STREAM_ERR_SUPERSEDED,
};
use p2p_server::{start_server, ServerConfig};
use std::sync::Arc;
use std::time::Duration;

async fn setup_connected_pair() -> (
    p2p_server::P2pServerHandle,
    P2pNode,
    P2pNode,
    p2p_core::P2pSession,
    p2p_core::P2pSession,
) {
    let srv = start_server(ServerConfig::default()).await.unwrap();
    let server_addrs = vec![srv.probe_addr, srv.relay_udp_addr];

    let nat_a = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(81, 56001),
        server_addrs.clone(),
        new_fault_controls(),
    )
    .await
    .unwrap();
    let nat_b = SimNatTransport::new(
        NatProfile::PortRestrictedCone,
        fake_lan_addr(82, 56002),
        server_addrs,
        new_fault_controls(),
    )
    .await
    .unwrap();

    let mut cfg_a = NodeConfig::new("ch-client", srv.signal_addr);
    cfg_a.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_a.probe_v4_addr = Some(srv.probe_addr);
    cfg_a.gather_system_interfaces = false;
    cfg_a.udp_v6_bind = None;
    cfg_a.custom_v4_transport = Some(Arc::clone(&nat_a) as _);

    let mut cfg_b = NodeConfig::new("ch-host", srv.signal_addr);
    cfg_b.server_cert_fp = Some(srv.tls_cert_fp);
    cfg_b.probe_v4_addr = Some(srv.probe_addr);
    cfg_b.gather_system_interfaces = false;
    cfg_b.udp_v6_bind = None;
    cfg_b.custom_v4_transport = Some(Arc::clone(&nat_b) as _);

    let node_a = P2pNode::start(cfg_a).await.unwrap();
    let node_b = P2pNode::start(cfg_b).await.unwrap();

    let (sess_a, sess_b) = tokio::join!(node_a.connect("ch-host"), node_b.accept());
    (srv, node_a, node_b, sess_a.unwrap(), sess_b.unwrap())
}

#[test]
fn test_video_frame_assembler_drops_incomplete_old_frame_without_blocking() {
    let mut asm = VideoFrameAssembler::default();
    // Frame 1 has 2 chunks, but chunk 1 is lost.
    assert!(asm
        .push_chunk(
            1,
            1000,
            VideoCodec::H264,
            VIDEO_FLAG_KEYFRAME,
            0,
            2,
            Bytes::from_static(b"f1-c0"),
        )
        .is_none());

    // Frame 2 arrives completely -> must immediately complete without waiting for frame 1!
    assert!(asm
        .push_chunk(2, 2000, VideoCodec::H264, 0, 0, 2, Bytes::from_static(b"f2-c0-"))
        .is_none());
    let f2 = asm
        .push_chunk(2, 2000, VideoCodec::H264, 0, 1, 2, Bytes::from_static(b"f2-c1"))
        .expect("frame 2 must assemble cleanly");
    assert_eq!(f2.frame_id, 2);
    assert_eq!(f2.payload.as_ref(), b"f2-c0-f2-c1");

    // Late arrival of frame 1 chunk 1 must be ignored (no backtracking).
    assert!(asm
        .push_chunk(
            1,
            1000,
            VideoCodec::H264,
            VIDEO_FLAG_KEYFRAME,
            1,
            2,
            Bytes::from_static(b"f1-c1"),
        )
        .is_none());
}

#[tokio::test]
async fn test_tls13_mtls_and_all_8_quic_channels_end_to_end() {
    let (_srv, node_a, node_b, raw_a, raw_b) = setup_connected_pair().await;

    // 0. Verify strict TLS 1.3 + mutual Ed25519 certificate fingerprint pinning
    let tls_a = raw_a.tls_info();
    let tls_b = raw_b.tls_info();
    assert_eq!(tls_a.tls_version, "TLSv1.3");
    assert_eq!(tls_b.tls_version, "TLSv1.3");
    assert_eq!(tls_a.alpn.as_deref(), Some("p2premote/1"));
    assert_eq!(tls_b.alpn.as_deref(), Some("p2premote/1"));
    assert_eq!(tls_a.peer_cert_fp, Some(node_b.cert_fingerprint()));
    assert_eq!(tls_b.peer_cert_fp, Some(node_a.cert_fingerprint()));

    // 1. AuthControl stream handshake (HMAC-SHA256 challenge-response)
    let (client_res, host_res) = tokio::join!(
        RemoteSession::connect_client(raw_a, "Win-Controller", "s3cr3t-pass", PermissionBits::ALL),
        RemoteSession::accept_host(raw_b, "s3cr3t-pass", PermissionBits::ALL),
    );
    let (client, mut client_ch) = client_res.unwrap();
    let (host, mut host_ch) = host_res.unwrap();
    assert_eq!(client.granted_permissions(), PermissionBits::ALL);
    assert_eq!(host.granted_permissions(), PermissionBits::ALL);
    assert_eq!(host.remote_client_name(), Some("Win-Controller"));

    // --- QUIC Datagram Channels ---

    // 2a. Screen Video over reliable per-GOP QUIC Stream (Host -> Client): 180 KiB IDR + P-frame
    let big_idr: Vec<u8> = (0..180 * 1024).map(|i| ((i * 13) % 251) as u8).collect();
    host.send_video_frame_stream(1, 16_666, VideoCodec::H264, true, big_idr.clone())
        .await
        .unwrap();
    let rx_idr = tokio::time::timeout(Duration::from_secs(3), client_ch.video_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_idr.frame_id, 1);
    assert_eq!(rx_idr.codec, VideoCodec::H264);
    assert!(rx_idr.is_keyframe);
    assert_eq!(rx_idr.payload.as_ref(), big_idr.as_slice());
    assert_eq!(client.video_rx_stats().stream_frames_received, 1);

    // 2b. Screen Video (Host -> Client): 12 KiB keyframe split across multiple datagrams
    let video_payload: Vec<u8> = (0..12_288).map(|i| (i % 251) as u8).collect();
    let sent_chunks = host
        .send_video_frame(10, 33_333, VideoCodec::H264, true, &video_payload)
        .unwrap();
    assert!(sent_chunks >= 10);
    let rx_video = tokio::time::timeout(Duration::from_secs(3), client_ch.video_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_video.frame_id, 10);
    assert_eq!(rx_video.codec, VideoCodec::H264);
    assert!(rx_video.is_keyframe);
    assert_eq!(rx_video.payload.as_ref(), video_payload.as_slice());

    // 3. Real-time Audio (Host -> Client)
    let audio_bytes = Bytes::from_static(b"opus-48khz-stereo-20ms-frame");
    host.send_audio_frame(5, 20_000, AudioCodec::Opus, 2, 48, audio_bytes.clone())
        .unwrap();
    let rx_audio = tokio::time::timeout(Duration::from_secs(3), client_ch.audio_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_audio.seq, 5);
    assert_eq!(rx_audio.codec, AudioCodec::Opus);
    assert_eq!(rx_audio.payload, audio_bytes);

    // 4. Mouse Move (Client -> Host) with out-of-order stale drop check
    client
        .send_mouse_move(1, MouseMoveMode::AbsoluteNormalized, 0, 1000, 2000)
        .unwrap();
    let mv1 = tokio::time::timeout(Duration::from_secs(2), host_ch.mouse_move_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mv1.seq, 1);
    assert_eq!((mv1.x, mv1.y), (1000, 2000));

    client
        .send_mouse_move(3, MouseMoveMode::AbsoluteNormalized, 0, 3000, 4000)
        .unwrap();
    let mv3 = tokio::time::timeout(Duration::from_secs(2), host_ch.mouse_move_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mv3.seq, 3);

    // Send stale seq=2 after seq=3 -> must be discarded!
    client
        .send_mouse_move(2, MouseMoveMode::AbsoluteNormalized, 0, 2000, 3000)
        .unwrap();
    client
        .send_mouse_move(4, MouseMoveMode::RelativeDelta, 0, -15, 20)
        .unwrap();
    let mv4 = tokio::time::timeout(Duration::from_secs(2), host_ch.mouse_move_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mv4.seq, 4);
    assert_eq!(mv4.mode, MouseMoveMode::RelativeDelta);

    // 4b. Hardware Cursor Position (Host -> Client over 14-byte QUIC Datagram)
    host.send_cursor_state(1, true, 12345, 54321, 3).unwrap();
    let rx_cur = tokio::time::timeout(Duration::from_secs(2), client_ch.cursor_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_cur.seq, 1);
    assert!(rx_cur.visible);
    assert_eq!((rx_cur.x_norm, rx_cur.y_norm, rx_cur.shape_id), (12345, 54321, 3));

    // 5. Network Probe (Client -> Host -> Client automatic ACK over QUIC Datagram)
    let probe_res = client
        .probe_network(256, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(probe_res.payload_bytes >= 280);
    assert!(probe_res.rtt < Duration::from_secs(1));

    // --- QUIC Stream Channels ---

    // 6. Control Commands (Client -> Host over AuthControl stream)
    let profile_cmd = AuthControlMsg::SetVideoProfile {
        width: 2560,
        height: 1440,
        fps: 60,
        bitrate_kbps: 12_000,
        codec: VideoCodec::H265,
    };
    client.send_control(&profile_cmd).await.unwrap();
    let rx_cmd = tokio::time::timeout(Duration::from_secs(2), host_ch.control_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_cmd, profile_cmd);

    // 7. Reliable Keyboard & Mouse Buttons (Client -> Host, 20 ordered events)
    for seq in 1..=20u32 {
        let ev = match seq % 3 {
            0 => ReliableInputEvent::MouseWheel {
                seq,
                dx: 0,
                dy: -120,
            },
            1 => ReliableInputEvent::Key {
                seq,
                scancode: 0x1E + seq,
                keycode: 65 + seq,
                pressed: seq % 2 == 1,
                modifiers: 0x01,
            },
            _ => ReliableInputEvent::MouseButton {
                seq,
                button: MouseButton::Left,
                pressed: true,
                display_id: 0,
                x_norm: 32768,
                y_norm: 32768,
            },
        };
        client.send_input(ev).await.unwrap();
    }
    for expected_seq in 1..=20u32 {
        let rx_ev = tokio::time::timeout(Duration::from_secs(2), host_ch.input_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let actual_seq = match rx_ev {
            ReliableInputEvent::Key { seq, .. }
            | ReliableInputEvent::MouseButton { seq, .. }
            | ReliableInputEvent::MouseWheel { seq, .. } => seq,
        };
        assert_eq!(actual_seq, expected_seq);
    }

    // 8. Bidirectional Clipboard Sync (SHA-256 verified)
    let clip_c2h = ClipboardSyncMsg::new(1, ClipboardMime::TextUtf8, "remote-clipboard-sync-你好");
    client.send_clipboard(&clip_c2h).await.unwrap();
    let rx_clip_h = tokio::time::timeout(Duration::from_secs(2), host_ch.clipboard_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_clip_h, clip_c2h);

    let clip_h2c = ClipboardSyncMsg::new(2, ClipboardMime::PngImage, vec![0x89, 0x50, 0x4E, 0x47]);
    host.send_clipboard(&clip_h2c).await.unwrap();
    let rx_clip_c = tokio::time::timeout(Duration::from_secs(2), client_ch.clipboard_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx_clip_c, clip_h2c);

    // 9a. File Transfer (in-memory 400 KiB multi-chunk transfer with SHA-256 verification)
    let file_bytes: Vec<u8> = (0..400 * 1024).map(|i| ((i * 31) % 256) as u8).collect();
    let recv_task = tokio::spawn(async move {
        let incoming = tokio::time::timeout(Duration::from_secs(5), host_ch.incoming_files_rx.recv())
            .await
            .unwrap()
            .unwrap();
        (incoming.accept_to_bytes().await.unwrap(), host_ch)
    });
    let sent_summary = client
        .send_file_bytes("capture-400k.bin", &file_bytes)
        .await
        .unwrap();
    let (rx_file, mut host_ch) = recv_task.await.unwrap();
    assert_eq!(rx_file.summary, sent_summary);
    assert_eq!(rx_file.data.as_ref(), file_bytes.as_slice());

    // 9b. File Transfer on disk with resume (start_offset = 100 KiB already present on receiver!)
    let tmp_dir = std::env::temp_dir().join(format!("p2p-file-resume-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let src_path = tmp_dir.join("src.dat");
    let dst_path = tmp_dir.join("dst.dat");
    std::fs::write(&src_path, &file_bytes).unwrap();
    // Pre-seed receiver with first 100 KiB + stale garbage tail beyond resume_offset to verify truncation
    let resume_offset = 100 * 1024u64;
    let mut partial_with_tail = file_bytes[..resume_offset as usize].to_vec();
    partial_with_tail.extend_from_slice(b"STALE-TAIL-MUST-BE-TRUNCATED");
    std::fs::write(&dst_path, &partial_with_tail).unwrap();

    let dst_clone = dst_path.clone();
    let resume_recv = tokio::spawn(async move {
        let incoming = tokio::time::timeout(Duration::from_secs(5), host_ch.incoming_files_rx.recv())
            .await
            .unwrap()
            .unwrap();
        incoming.accept_to_path(&dst_clone, resume_offset).await.unwrap()
    });
    let resume_sent = client.send_file_path(&src_path).await.unwrap();
    let resume_rx = resume_recv.await.unwrap();
    assert_eq!(resume_sent, resume_rx);
    assert_eq!(std::fs::read(&dst_path).unwrap(), file_bytes);

    let _ = std::fs::remove_dir_all(&tmp_dir);
    client.close();
    host.close();
}

#[tokio::test]
async fn test_auth_control_rejects_wrong_secret_and_enforces_permissions() {
    // Part A: wrong access secret rejected immediately with explicit reason (no 30s idle hang)
    {
        let (_srv, _na, _nb, raw_a, raw_b) = setup_connected_pair().await;
        let started = std::time::Instant::now();
        let (c, h) = tokio::join!(
            RemoteSession::connect_client(raw_a, "bad-client", "wrong-pass", PermissionBits::ALL),
            RemoteSession::accept_host(raw_b, "correct-pass", PermissionBits::ALL),
        );
        let elapsed = started.elapsed();
        let c_err = c.err().expect("client must fail when secret is wrong");
        assert!(
            c_err.to_string().contains("invalid access secret"),
            "expected explicit rejection reason, got: {c_err}"
        );
        assert!(h.is_err(), "host must reject invalid HMAC");
        assert!(
            elapsed < Duration::from_secs(3),
            "auth rejection must complete quickly without QUIC idle timeout, took {elapsed:?}"
        );
    }

    // Part B: view-only host rejects FileTransfer stream & drops unauthorized MouseMove datagrams
    {
        let (_srv, _na, _nb, raw_a, raw_b) = setup_connected_pair().await;
        let view_only = PermissionBits(PermissionBits::VIEW_SCREEN);
        let (c, h) = tokio::join!(
            RemoteSession::connect_client(raw_a, "viewer", "ok-pass", PermissionBits::ALL),
            RemoteSession::accept_host(raw_b, "ok-pass", view_only),
        );
        let (client, _c_ch) = c.unwrap();
        let (_host, mut h_ch) = h.unwrap();
        assert_eq!(client.granted_permissions(), view_only);

        // Unauthorized MouseMove datagram must be silently dropped by host
        client
            .send_mouse_move(1, MouseMoveMode::AbsoluteNormalized, 0, 500, 600)
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), h_ch.mouse_move_rx.recv())
                .await
                .is_err(),
            "view-only host must drop MouseMove datagrams"
        );

        let err = client
            .send_file_bytes("blocked.txt", b"should-be-rejected")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("FILE_TRANSFER"),
            "unexpected error: {err}"
        );
    }

    // Part C: explicit file transfer rejection & safe_file_name path-traversal sanitization
    {
        let (_srv, _na, _nb, raw_a, raw_b) = setup_connected_pair().await;
        let (c, h) = tokio::join!(
            RemoteSession::connect_client(raw_a, "sender", "ok-pass", PermissionBits::ALL),
            RemoteSession::accept_host(raw_b, "ok-pass", PermissionBits::ALL),
        );
        let (client, _c_ch) = c.unwrap();
        let (_host, mut h_ch) = h.unwrap();

        let reject_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(3), h_ch.incoming_files_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(incoming.safe_file_name().as_deref(), Some("evil.txt"));
            incoming.reject("user declined transfer").await.unwrap();
        });

        let err = client
            .send_file_bytes("../../etc/evil.txt", b"payload")
            .await
            .unwrap_err();
        reject_task.await.unwrap();
        assert!(
            err.to_string().contains("user declined transfer"),
            "unexpected error: {err}"
        );
    }
}

#[tokio::test]
async fn test_video_uni_stream_gop_epoch_fence_stops_stale_gop_and_prevents_interleaving() {
    let (_srv, _na, _nb, raw_a, raw_b) = setup_connected_pair().await;
    let (client_res, host_res) = tokio::join!(
        RemoteSession::connect_client(raw_a, "gop-viewer", "gop-secret", PermissionBits::ALL),
        RemoteSession::accept_host(raw_b, "gop-secret", PermissionBits::ALL),
    );
    let (client, mut client_ch) = client_res.unwrap();
    let (host, _host_ch) = host_res.unwrap();

    // Helper to write one VideoStream frame over a raw QUIC uni-stream.
    async fn write_raw_frame(
        send: &mut quinn::SendStream,
        frame_id: u32,
        is_keyframe: bool,
        payload: Bytes,
    ) -> Result<(), quinn::WriteError> {
        let hdr = encode_video_stream_frame_header(
            frame_id,
            frame_id as u64 * 16_666,
            VideoCodec::H264,
            is_keyframe,
            payload.len(),
        )
        .unwrap();
        let mut chunks = [Bytes::copy_from_slice(&hdr), payload];
        send.write_all_chunks(&mut chunks).await
    }

    // 1. Open GOP 1 uni-stream and deliver IDR (frame 1), keeping the stream open like a stalled old GOP.
    let mut gop1_send = host.session().open_uni().await.unwrap();
    gop1_send
        .write_all(&encode_video_stream_header(1))
        .await
        .unwrap();
    write_raw_frame(&mut gop1_send, 1, true, Bytes::from_static(b"gop1-idr"))
        .await
        .unwrap();
    let rx1 = tokio::time::timeout(Duration::from_secs(2), client_ch.video_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx1.frame_id, 1);
    assert!(rx1.is_keyframe);
    assert_eq!(client.active_rx_gop_id(), 1);

    // 2. Open GOP 2 uni-stream and deliver new IDR (frame 2) BEFORE GOP 1 finishes.
    let mut gop2_send = host.session().open_uni().await.unwrap();
    gop2_send
        .write_all(&encode_video_stream_header(2))
        .await
        .unwrap();
    write_raw_frame(&mut gop2_send, 2, true, Bytes::from_static(b"gop2-idr"))
        .await
        .unwrap();
    let rx2 = tokio::time::timeout(Duration::from_secs(2), client_ch.video_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx2.frame_id, 2);
    assert!(rx2.is_keyframe);
    assert_eq!(client.active_rx_gop_id(), 2);

    // 3. Receiver MUST immediately send STOP_SENDING(VIDEO_STREAM_ERR_SUPERSEDED) on GOP 1 stream!
    let stop_code = tokio::time::timeout(Duration::from_secs(2), gop1_send.stopped())
        .await
        .expect("receiver must actively stop superseded GOP 1 stream")
        .unwrap();
    assert_eq!(stop_code, Some(VIDEO_STREAM_ERR_SUPERSEDED.into()));

    // 4. Even if a late-arriving stale GOP 1 uni-stream arrives AFTER GOP 2 IDR, it must be stopped & dropped.
    let mut late_gop1 = host.session().open_uni().await.unwrap();
    late_gop1
        .write_all(&encode_video_stream_header(1))
        .await
        .unwrap();
    let _ = write_raw_frame(&mut late_gop1, 999, false, Bytes::from_static(b"stale-p")).await;
    let late_stop = tokio::time::timeout(Duration::from_secs(2), late_gop1.stopped())
        .await
        .expect("late stale GOP stream must be stopped immediately")
        .unwrap();
    assert_eq!(late_stop, Some(VIDEO_STREAM_ERR_SUPERSEDED.into()));

    // 5. GOP 2 P-frame (frame 3) arrives cleanly with ZERO stale GOP 1 frames interleaved.
    write_raw_frame(&mut gop2_send, 3, false, Bytes::from_static(b"gop2-p1"))
        .await
        .unwrap();
    let rx3 = tokio::time::timeout(Duration::from_secs(2), client_ch.video_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx3.frame_id, 3);
    assert!(!rx3.is_keyframe);
    assert_eq!(rx3.payload.as_ref(), b"gop2-p1");
    assert!(client.video_rx_stats().stale_gop_streams_stopped >= 2);

    // 6. Legacy bidirectional VideoStream must be rejected with reset/stop.
    let (mut bad_bi_send, _bad_bi_recv) = host.session().open_bi().await.unwrap();
    write_stream_kind(&mut bad_bi_send, StreamKind::VideoStream)
        .await
        .unwrap();
    let bi_stop = tokio::time::timeout(Duration::from_secs(2), bad_bi_send.stopped())
        .await
        .expect("bidirectional VideoStream must be rejected")
        .unwrap();
    assert!(bi_stop.is_some());

    client.close();
    host.close();
}

#[tokio::test]
async fn test_quic_stream_priorities_and_gop_rotation() {
    let (_srv, _na, _nb, raw_a, raw_b) = setup_connected_pair().await;
    let (client_res, host_res) = tokio::join!(
        RemoteSession::connect_client(raw_a, "prio-viewer", "prio-secret", PermissionBits::ALL),
        RemoteSession::accept_host(raw_b, "prio-secret", PermissionBits::ALL),
    );
    let (client, mut client_ch) = client_res.unwrap();
    let (host, _host_ch) = host_res.unwrap();

    // AuthControl streams on both sides must be +100.
    assert_eq!(client.control_stream_priority().await, Some(STREAM_PRIORITY_AUTH_CONTROL));
    assert_eq!(host.control_stream_priority().await, Some(STREAM_PRIORITY_AUTH_CONTROL));

    // InputReliable (+100) and ClipboardSync (0).
    client
        .send_input(ReliableInputEvent::Key {
            seq: 1,
            keycode: 65,
            scancode: 0x1E,
            pressed: true,
            modifiers: 0,
        })
        .await
        .unwrap();
    assert_eq!(client.input_stream_priority().await, Some(STREAM_PRIORITY_INPUT_RELIABLE));

    client
        .send_clipboard(&ClipboardSyncMsg::new(1, ClipboardMime::TextUtf8, "hi"))
        .await
        .unwrap();
    assert_eq!(client.clipboard_stream_priority().await, Some(STREAM_PRIORITY_CLIPBOARD));

    // VideoStream: active priority +50, same GOP for P-frame, monotonic GOP rotation on H.264 IDR.
    host.send_video_frame_stream(1, 1000, VideoCodec::H264, true, Bytes::from_static(b"idr-1"))
        .await
        .unwrap();
    assert_eq!(host.active_video_stream_info().await, Some((1, STREAM_PRIORITY_VIDEO_ACTIVE)));

    host.send_video_frame_stream(2, 2000, VideoCodec::H264, false, Bytes::from_static(b"p-1"))
        .await
        .unwrap();
    assert_eq!(host.active_video_stream_info().await, Some((1, STREAM_PRIORITY_VIDEO_ACTIVE)));

    host.send_video_frame_stream(3, 3000, VideoCodec::H264, true, Bytes::from_static(b"idr-2"))
        .await
        .unwrap();
    assert_eq!(host.active_video_stream_info().await, Some((2, STREAM_PRIORITY_VIDEO_ACTIVE)));

    // Client must receive at least the latest GOP 2 IDR cleanly and advance active_rx_gop_id to 2.
    let mut saw_idr2 = false;
    for _ in 0..3 {
        let f = tokio::time::timeout(Duration::from_secs(2), client_ch.video_rx.recv())
            .await
            .unwrap()
            .unwrap();
        if f.frame_id == 3 {
            assert!(f.is_keyframe);
            assert_eq!(f.payload.as_ref(), b"idr-2");
            saw_idr2 = true;
            break;
        }
    }
    assert!(saw_idr2, "must receive GOP 2 IDR frame");
    assert_eq!(client.active_rx_gop_id(), 2);

    client.close();
    host.close();
}
