use p2p_media::video_codec::{nv12_to_rgba, rgba_to_nv12};
use p2p_media::{
    AutoVideoDecoder, AutoVideoEncoder, CapturedFrame, CapturedStepFrame, DecodedPixelFormat,
    ScreenCapturer, VideoEncoderPreference,
};
use p2p_proto::app::VideoCodec;

fn make_gradient_frame(w: u32, h: u32) -> CapturedFrame {
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let i = ((y * w + x) * 4) as usize;
            rgba[i] = ((x * 255) / w) as u8;
            rgba[i + 1] = ((y * 255) / h) as u8;
            rgba[i + 2] = 140;
            rgba[i + 3] = 255;
        }
    }
    CapturedFrame {
        width: w,
        height: h,
        rgba,
    }
}

#[test]
fn adaptive_jpeg_encode_decode_roundtrip() {
    let frame = make_gradient_frame(640, 360);
    let mut enc = AutoVideoEncoder::new(VideoEncoderPreference::AdaptiveJpeg, 4000, 30);
    let pkt = enc.encode(&frame).unwrap().expect("jpeg must produce packet");
    assert_eq!(pkt.codec, VideoCodec::Jpeg);
    assert!(pkt.is_keyframe);
    assert!(!pkt.data.is_empty());

    let mut dec = AutoVideoDecoder::new();
    let decoded = dec
        .decode(pkt.codec, &pkt.data)
        .unwrap()
        .expect("jpeg must decode");
    assert_eq!(decoded.width, 640);
    assert_eq!(decoded.height, 360);
    assert_eq!(decoded.rgba.len(), 640 * 360 * 4);
}

#[test]
fn nv12_roundtrip_preserves_dimensions_and_colors() {
    let frame = make_gradient_frame(128, 64);
    let mut nv12 = Vec::new();
    rgba_to_nv12(&frame.rgba, 128, 64, &mut nv12);
    assert_eq!(nv12.len(), 128 * 64 * 3 / 2);

    let rgba = nv12_to_rgba(&nv12, 128, 64, 128);
    assert_eq!(rgba.len(), 128 * 64 * 4);
    let mid = (32 * 128 + 64) * 4;
    assert!((rgba[mid] as i32 - frame.rgba[mid] as i32).abs() < 16);
    assert!((rgba[mid + 1] as i32 - frame.rgba[mid + 1] as i32).abs() < 16);
    assert!((rgba[mid + 2] as i32 - frame.rgba[mid + 2] as i32).abs() < 16);
}

#[test]
fn auto_encoder_and_decoder_work_end_to_end() {
    let frame = make_gradient_frame(640, 360);
    let mut enc = AutoVideoEncoder::new(VideoEncoderPreference::Auto, 3000, 30);
    let mut dec = AutoVideoDecoder::new();

    let mut decoded_any = false;
    for _ in 0..16 {
        std::thread::sleep(std::time::Duration::from_millis(5));
        if let Some(pkt) = enc.encode(&frame).unwrap() {
            println!("Encoded packet: codec={:?} keyframe={} bytes={} backend={} hw_err={:?}", pkt.codec, pkt.is_keyframe, pkt.data.len(), enc.active_codec_name(), enc.last_hw_error());
            if let Some(out) = dec.decode(pkt.codec, &pkt.data).unwrap() {
                assert_eq!(out.width, 640);
                assert_eq!(out.height, 360);
                decoded_any = true;
                break;
            }
        }
    }
    assert!(
        decoded_any,
        "AutoVideoEncoder ({}) + AutoVideoDecoder must produce a decoded frame",
        enc.active_codec_name()
    );
}

#[test]
fn bgra_encode_and_midstream_keyframe_request_never_breaks_h264() {
    let w = 640u32;
    let h = 360u32;
    let mut bgra = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let i = ((y * w + x) * 4) as usize;
            bgra[i] = 140;
            bgra[i + 1] = ((y * 255) / h) as u8;
            bgra[i + 2] = ((x * 255) / w) as u8;
            bgra[i + 3] = 255;
        }
    }

    let mut enc = AutoVideoEncoder::new(VideoEncoderPreference::Auto, 4000, 30);
    let mut dec = AutoVideoDecoder::new();
    let mut initial_codec = None;
    let mut decoded_after_kf = 0usize;

    for i in 0..24 {
        // Trigger a mid-stream RequestKeyframe (historically broke async HW MFT via COMMAND_FLUSH!)
        if i == 8 {
            enc.request_keyframe();
            enc.set_bitrate(2500);
        }
        let pkts = enc.encode_bgra_packets(w, h, &bgra).unwrap();
        for pkt in pkts {
            if initial_codec.is_none() {
                initial_codec = Some(pkt.codec);
            }
            // Codec must NOT silently degrade to JPEG after mid-stream keyframe request!
            assert_eq!(
                Some(pkt.codec),
                initial_codec,
                "encoder degraded mid-stream from {:?} to {:?} (hw_err={:?})",
                initial_codec,
                pkt.codec,
                enc.last_hw_error()
            );
            if let Ok(Some(out)) = dec.decode(pkt.codec, &pkt.data) {
                assert_eq!((out.width, out.height), (w, h));
                if i >= 8 {
                    decoded_after_kf += 1;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        decoded_after_kf > 0,
        "must continue decoding smoothly after mid-stream keyframe request"
    );
    println!(
        "Mid-stream keyframe test OK: backend={} decoder={} codec={:?} decoded_after_kf={} hw_err={:?}",
        enc.active_codec_name(),
        dec.backend_name(),
        initial_codec,
        decoded_after_kf,
        enc.last_hw_error()
    );
}

#[test]
fn dxva_hw_decode_outputs_native_nv12_with_zero_steady_state_reallocation() {
    let w = 640u32;
    let h = 360u32;
    let mut bgra = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let i = ((y * w + x) * 4) as usize;
            bgra[i] = 180;
            bgra[i + 1] = ((y * 255) / h) as u8;
            bgra[i + 2] = ((x * 255) / w) as u8;
            bgra[i + 3] = 255;
        }
    }

    let mut enc = AutoVideoEncoder::new(VideoEncoderPreference::Auto, 4000, 30);
    let mut dec = AutoVideoDecoder::new();
    let mut reused_buf: Vec<u8> = Vec::with_capacity((w * h * 4) as usize);
    let initial_ptr = reused_buf.as_ptr();
    let initial_cap = reused_buf.capacity();

    let mut nv12_frames = 0usize;
    let mut any_frames = 0usize;
    for _ in 0..20 {
        let pkts = enc.encode_bgra_packets(w, h, &bgra).unwrap();
        for pkt in pkts {
            if let Ok(Some((dw, dh, fmt))) = dec.decode_into(pkt.codec, &pkt.data, &mut reused_buf)
            {
                assert_eq!((dw, dh), (w, h));
                any_frames += 1;
                if let DecodedPixelFormat::Nv12 {
                    y_stride,
                    uv_offset,
                    ..
                } = fmt
                {
                    nv12_frames += 1;
                    assert_eq!(y_stride, w);
                    assert_eq!(uv_offset, (w * h) as usize);
                    assert_eq!(reused_buf.len(), (w * h * 3 / 2) as usize);
                }
                // Pre-allocated ping-pong buffer must NEVER reallocate across frames!
                assert_eq!(reused_buf.as_ptr(), initial_ptr);
                assert_eq!(reused_buf.capacity(), initial_cap);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(any_frames > 0, "must decode at least one frame");
    #[cfg(target_os = "windows")]
    assert!(
        nv12_frames > 0,
        "Windows H.264 decoder must output native NV12 for WGSL shader rendering"
    );
    println!(
        "Native NV12 zero-alloc decode test OK: decoder='{}' total_frames={} nv12_frames={}",
        dec.backend_name(),
        any_frames,
        nv12_frames
    );
}

#[test]
fn screen_capturer_initializes_and_downscales() {
    let f = make_gradient_frame(1920, 1080).downscale_if_needed(1280, 720);
    assert_eq!(f.width, 1280);
    assert_eq!(f.height, 720);
    if let Ok(mut cap) = ScreenCapturer::new(0) {
        println!("ScreenCapturer backend: {}", cap.backend_name());
        let mut enc = AutoVideoEncoder::new(VideoEncoderPreference::Auto, 4000, 30);
        if let Some(ctx) = cap.dxgi_device_context() {
            enc.attach_dxgi_manager(ctx);
        }
        let mut dec = AutoVideoDecoder::new();
        let mut bgra = Vec::new();
        let mut got_gpu_nv12 = false;
        let mut encoded_ok = false;

        for _ in 0..10 {
            let prefer_gpu = enc.wants_gpu_nv12();
            if let Ok(step) = cap.capture_step(1280, 720, prefer_gpu, &mut bgra) {
                match step.frame {
                    Some(CapturedStepFrame::GpuNv12(nv12)) => {
                        got_gpu_nv12 = true;
                        let pkts = enc.encode_gpu_nv12_packets(&nv12).unwrap();
                        if !pkts.is_empty() {
                            encoded_ok = true;
                            for pkt in pkts {
                                let _ = dec.decode(pkt.codec, &pkt.data);
                            }
                            break;
                        }
                    }
                    Some(CapturedStepFrame::CpuBgra { width, height }) => {
                        let pkts = enc.encode_bgra_packets(width, height, &bgra).unwrap();
                        if !pkts.is_empty() {
                            encoded_ok = true;
                            break;
                        }
                    }
                    None => {}
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(16));
        }
        println!(
            "GPU zero-copy pipeline check: backend='{}' encoder='{}' got_gpu_nv12={} encoded_ok={} hw_err={:?}",
            cap.backend_name(),
            enc.active_codec_name(),
            got_gpu_nv12,
            encoded_ok,
            enc.last_hw_error()
        );
    }
}
