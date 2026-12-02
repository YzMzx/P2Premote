use bytes::Bytes;
use p2p_proto::app::{
    compute_auth_response_hmac, encode_video_frame_datagrams, fragment_video_frame,
    read_auth_control_msg, read_clipboard_msg, read_file_frame, read_reliable_input,
    read_stream_kind, read_video_stream_frame_pooled, read_video_stream_gop_id,
    verify_auth_response_hmac, write_auth_control_msg, write_clipboard_msg, write_file_frame,
    write_reliable_input, write_stream_kind, write_video_stream_frame, write_video_stream_header,
    AppDatagram, AudioCodec, AuthControlMsg, ClipboardMime, ClipboardSyncMsg, FileTransferFrame,
    MouseButton, MouseMoveMode, PermissionBits, ReliableInputEvent, StreamKind, VideoCodec,
    VideoFrameBufPool, VIDEO_CHUNK_HEADER_LEN, VIDEO_FLAG_KEYFRAME,
};
use p2p_proto::crypto::SessionId;
use p2p_proto::tls::{
    build_tls13_client_config, build_tls13_server_config, PinnedServerCertVerifier,
    SelfSignedIdentity,
};

#[test]
fn app_datagram_all_4_channels_roundtrip() {
    let video = AppDatagram::VideoChunk {
        frame_id: 42,
        pts_us: 1_234_567_890,
        codec: VideoCodec::H265,
        flags: VIDEO_FLAG_KEYFRAME,
        chunk_idx: 2,
        chunk_count: 5,
        payload: Bytes::from_static(b"encoded-hevc-nal-slice"),
    };
    assert_eq!(AppDatagram::decode(video.encode()).unwrap(), video);

    let audio = AppDatagram::AudioFrame {
        seq: 77,
        pts_us: 999_000,
        codec: AudioCodec::Opus,
        channels: 2,
        sample_rate_khz: 48,
        payload: Bytes::from_static(b"opus-frame-bytes"),
    };
    assert_eq!(AppDatagram::decode(audio.encode()).unwrap(), audio);

    let mouse = AppDatagram::MouseMove {
        seq: 1024,
        mode: MouseMoveMode::RelativeDelta,
        display_id: 1,
        x: -18,
        y: 25,
    };
    assert_eq!(AppDatagram::decode(mouse.encode()).unwrap(), mouse);

    let probe = AppDatagram::NetProbe {
        probe_id: 9,
        is_ack: false,
        send_ts_us: 111_222,
        peer_rx_ts_us: 0,
        padding_len: 128,
    };
    let enc = probe.encode();
    assert_eq!(enc.len(), 24 + 128);
    assert_eq!(AppDatagram::decode(enc).unwrap(), probe);

    let cursor = AppDatagram::CursorState {
        seq: 88,
        visible: true,
        x_norm: 12345,
        y_norm: 54321,
        shape_id: 7,
    };
    let enc_cur = cursor.encode();
    assert_eq!(enc_cur.len(), 14);
    assert_eq!(AppDatagram::decode(enc_cur).unwrap(), cursor);

    let raw_rgba = [0u8, 0, 0, 0]
        .repeat(100)
        .into_iter()
        .chain([255u8, 255, 255, 255].repeat(20))
        .collect::<Vec<u8>>();
    let rle = p2p_proto::app::encode_rgba_rle(&raw_rgba);
    assert!(rle.len() < raw_rgba.len() / 10);
    assert_eq!(p2p_proto::app::decode_rgba_rle(&rle, 120).unwrap(), raw_rgba);
}

#[test]
fn video_fragmentation_splits_cleanly() {
    let payload = vec![0xABu8; 3000];
    let chunks = fragment_video_frame(7, 5000, VideoCodec::Av1, true, &payload, 1000).unwrap();
    assert_eq!(chunks.len(), 3);
    let mut rebuilt = Vec::new();
    for (idx, c) in chunks.into_iter().enumerate() {
        match c {
            AppDatagram::VideoChunk {
                frame_id,
                chunk_idx,
                chunk_count,
                flags,
                payload,
                ..
            } => {
                assert_eq!(frame_id, 7);
                assert_eq!(chunk_idx as usize, idx);
                assert_eq!(chunk_count, 3);
                assert_eq!(flags, VIDEO_FLAG_KEYFRAME);
                rebuilt.extend_from_slice(&payload);
            }
            _ => panic!("expected VideoChunk"),
        }
    }
    assert_eq!(rebuilt, payload);
}

#[test]
fn auth_hmac_verification() {
    let sid = SessionId::random();
    let nonce = [0x3Cu8; 32];
    let tag = compute_auth_response_hmac("top-secret", &sid, &nonce);
    assert!(verify_auth_response_hmac("top-secret", &sid, &nonce, &tag));
    assert!(!verify_auth_response_hmac("wrong-secret", &sid, &nonce, &tag));
}

#[tokio::test]
async fn stream_frames_all_4_channels_roundtrip() {
    // 1. StreamKind + AuthControl
    let mut buf = Vec::new();
    write_stream_kind(&mut buf, StreamKind::AuthControl)
        .await
        .unwrap();
    let ctrl_msg = AuthControlMsg::SetVideoProfile {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_kbps: 8000,
        codec: VideoCodec::H264,
    };
    write_auth_control_msg(&mut buf, &ctrl_msg).await.unwrap();
    let mut cur = &buf[..];
    assert_eq!(read_stream_kind(&mut cur).await.unwrap(), StreamKind::AuthControl);
    assert_eq!(read_auth_control_msg(&mut cur).await.unwrap(), ctrl_msg);

    // 2. InputReliable
    let mut buf = Vec::new();
    let events = [
        ReliableInputEvent::Key {
            seq: 1,
            scancode: 0x1E,
            keycode: 65,
            pressed: true,
            modifiers: 0x02,
        },
        ReliableInputEvent::MouseButton {
            seq: 2,
            button: MouseButton::Right,
            pressed: true,
            display_id: 0,
            x_norm: 40000,
            y_norm: 20000,
        },
        ReliableInputEvent::MouseWheel {
            seq: 3,
            dx: 0,
            dy: -120,
        },
    ];
    for e in &events {
        write_reliable_input(&mut buf, e).await.unwrap();
    }
    let mut cur = &buf[..];
    for expected in &events {
        assert_eq!(&read_reliable_input(&mut cur).await.unwrap(), expected);
    }

    // 3. ClipboardSync
    let mut buf = Vec::new();
    let clip = ClipboardSyncMsg::new(11, ClipboardMime::TextUtf8, "clipboard-utf8-你好");
    assert!(clip.verify_digest());
    write_clipboard_msg(&mut buf, &clip).await.unwrap();
    let mut cur = &buf[..];
    let dec_clip = read_clipboard_msg(&mut cur).await.unwrap();
    assert_eq!(dec_clip, clip);
    assert!(dec_clip.verify_digest());

    // 4. FileTransfer
    let mut buf = Vec::new();
    let frames = [
        FileTransferFrame::Offer {
            transfer_id: 1,
            file_name: "demo.bin".into(),
            total_size: 1234,
            sha256: [0x11; 32],
        },
        FileTransferFrame::Accept {
            transfer_id: 1,
            start_offset: 512,
        },
        FileTransferFrame::Reject {
            transfer_id: 2,
            reason: "denied".into(),
        },
        FileTransferFrame::Chunk {
            offset: 512,
            data: Bytes::from_static(b"chunk-payload"),
        },
        FileTransferFrame::Complete {
            transfer_id: 1,
            total_bytes: 1234,
            sha256: [0x11; 32],
        },
        FileTransferFrame::Verified {
            transfer_id: 1,
            ok: true,
            message: "ok".into(),
        },
    ];
    for f in &frames {
        write_file_frame(&mut buf, f).await.unwrap();
    }
    let mut cur = &buf[..];
    for expected in &frames {
        assert_eq!(&read_file_frame(&mut cur).await.unwrap(), expected);
    }
}

#[test]
fn persistent_identity_and_tls13_config_builders() {
    let dir = std::env::temp_dir().join(format!(
        "p2p-proto-cert-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let cert_path = dir.join("server.cert.der");
    let key_path = dir.join("server.key.der");

    let id1 = SelfSignedIdentity::load_or_generate(&cert_path, &key_path, "p2p-server").unwrap();
    let id2 = SelfSignedIdentity::load_or_generate(&cert_path, &key_path, "p2p-server").unwrap();
    assert_eq!(id1.fingerprint, id2.fingerprint);

    let srv_cfg = build_tls13_server_config(&id1, None, vec![b"p2premote/1".to_vec()]).unwrap();
    assert_eq!(srv_cfg.alpn_protocols, vec![b"p2premote/1".to_vec()]);

    let cli_cfg = build_tls13_client_config(
        PinnedServerCertVerifier::pinned(id1.fingerprint),
        Some(&id2),
        vec![b"p2premote/1".to_vec()],
    )
    .unwrap();
    assert_eq!(cli_cfg.alpn_protocols, vec![b"p2premote/1".to_vec()]);

    let _ = std::fs::remove_dir_all(&dir);
    assert!(PermissionBits::ALL.contains(PermissionBits::FILE_TRANSFER));
}

#[test]
fn encode_video_frame_datagrams_single_slab_matches_fragment_encode() {
    let payload: Vec<u8> = (0..3456).map(|i| ((i * 31) & 0xFF) as u8).collect();
    let direct = encode_video_frame_datagrams(99, 777_000, VideoCodec::H264, true, &payload, 1000).unwrap();
    let legacy: Vec<Bytes> = fragment_video_frame(99, 777_000, VideoCodec::H264, true, &payload, 1000)
        .unwrap()
        .into_iter()
        .map(|dg| dg.encode())
        .collect();
    assert_eq!(direct, legacy);
    assert_eq!(direct.len(), 4);

    // Verify all chunks were zero-copy sliced from a single contiguous BytesMut slab.
    let base = direct[0].as_ptr() as usize;
    let mut expected_off = 0usize;
    let mut rebuilt = Vec::with_capacity(payload.len());
    for (idx, pkt) in direct.iter().enumerate() {
        assert_eq!(pkt.as_ptr() as usize, base + expected_off);
        expected_off += pkt.len();
        match AppDatagram::decode(pkt.clone()).unwrap() {
            AppDatagram::VideoChunk {
                frame_id,
                pts_us,
                codec,
                flags,
                chunk_idx,
                chunk_count,
                payload,
            } => {
                assert_eq!(frame_id, 99);
                assert_eq!(pts_us, 777_000);
                assert_eq!(codec, VideoCodec::H264);
                assert_eq!(flags, VIDEO_FLAG_KEYFRAME);
                assert_eq!(chunk_idx, idx as u16);
                assert_eq!(chunk_count, 4);
                rebuilt.extend_from_slice(&payload);
            }
            other => panic!("expected VideoChunk, got {other:?}"),
        }
    }
    assert_eq!(rebuilt, payload);

    // Empty payload produces a single header-only datagram.
    let empty = encode_video_frame_datagrams(1, 0, VideoCodec::H264, false, &[], 1000).unwrap();
    assert_eq!(empty.len(), 1);
    assert_eq!(empty[0].len(), VIDEO_CHUNK_HEADER_LEN);
}

#[tokio::test]
async fn video_stream_gop_header_and_pooled_bytesmut_roundtrip() {
    let mut wire = Vec::new();
    write_video_stream_header(&mut wire, 42).await.unwrap();
    let f1 = Bytes::from(vec![0x11u8; 4096]);
    let f2 = Bytes::from(vec![0x22u8; 8192]);
    let f3 = Bytes::new();
    write_video_stream_frame(&mut wire, 1, 1000, VideoCodec::H264, true, f1.clone())
        .await
        .unwrap();
    write_video_stream_frame(&mut wire, 2, 2000, VideoCodec::H264, false, f2.clone())
        .await
        .unwrap();
    write_video_stream_frame(&mut wire, 3, 3000, VideoCodec::H264, false, f3.clone())
        .await
        .unwrap();

    let pool = VideoFrameBufPool::new(64 * 1024, 2, 1024 * 1024);
    assert_eq!(pool.pooled_count(), 0);
    let mut cur = &wire[..];
    assert_eq!(read_stream_kind(&mut cur).await.unwrap(), StreamKind::VideoStream);
    assert_eq!(read_video_stream_gop_id(&mut cur).await.unwrap(), 42);

    {
        let mut slab = pool.checkout();
        let r1 = read_video_stream_frame_pooled(&mut cur, &mut slab).await.unwrap();
        let r2 = read_video_stream_frame_pooled(&mut cur, &mut slab).await.unwrap();
        let r3 = read_video_stream_frame_pooled(&mut cur, &mut slab).await.unwrap();
        assert_eq!(r1.frame_id, 1);
        assert!(r1.is_keyframe);
        assert_eq!(r1.payload, f1);
        assert_eq!(r2.frame_id, 2);
        assert!(!r2.is_keyframe);
        assert_eq!(r2.payload, f2);
        assert_eq!(r3.frame_id, 3);
        assert!(r3.payload.is_empty());
        // r1 and r2 should be carved from the same reusable slab.
        assert_eq!(r2.payload.as_ptr() as usize, r1.payload.as_ptr() as usize + r1.payload.len());
    }
    assert_eq!(pool.pooled_count(), 1);
}
