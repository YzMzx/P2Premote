use crate::capture::CapturedFrame;
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use p2p_proto::app::VideoCodec;
use tracing::{info, warn};

/// Preferred video encoder backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoEncoderPreference {
    /// Prefer Windows Media Foundation Hardware H.264, automatically falling back to fast pure-Rust JPEG.
    Auto,
    /// Force Windows Media Foundation H.264 (falls back to JPEG if unavailable).
    H264Hardware,
    /// Pure-Rust ultra-low-latency adaptive JPEG (cross-platform, zero decoder latency).
    AdaptiveJpeg,
}

#[derive(Debug, Clone)]
pub struct EncodedVideoPacket {
    pub codec: VideoCodec,
    pub is_keyframe: bool,
    pub data: Bytes,
}

#[derive(Debug, Clone)]
pub struct DecodedVideoFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Adaptive pure-Rust JPEG encoder (fits frames cleanly within QUIC Datagram burst budget).
pub struct AdaptiveJpegEncoder {
    quality: u8,
    target_max_bytes: usize,
}

impl AdaptiveJpegEncoder {
    pub fn new(target_bitrate_kbps: u32, fps: u8) -> Self {
        let budget = ((target_bitrate_kbps as usize * 1000 / 8) / (fps.max(1) as usize))
            .clamp(24_000, 140_000);
        Self {
            quality: 72,
            target_max_bytes: budget,
        }
    }

    pub fn set_profile(&mut self, target_bitrate_kbps: u32, fps: u8) {
        self.target_max_bytes = ((target_bitrate_kbps as usize * 1000 / 8)
            / (fps.max(1) as usize))
            .clamp(24_000, 140_000);
    }

    pub fn encode(&mut self, frame: &CapturedFrame) -> Result<EncodedVideoPacket> {
        let mut out = Vec::with_capacity(self.target_max_bytes.min(128 * 1024));
        let enc = jpeg_encoder::Encoder::new(&mut out, self.quality);
        enc.encode(
            &frame.rgba,
            frame.width as u16,
            frame.height as u16,
            jpeg_encoder::ColorType::Rgba,
        )
        .map_err(|e| anyhow!("jpeg encode failed: {e}"))?;

        // Smooth adaptive quality controller to stay within QUIC datagram budget
        if out.len() > self.target_max_bytes && self.quality > 35 {
            self.quality = self.quality.saturating_sub(4).max(35);
        } else if out.len() * 4 < self.target_max_bytes * 3 && self.quality < 85 {
            self.quality = (self.quality + 2).min(85);
        }

        Ok(EncodedVideoPacket {
            codec: VideoCodec::Jpeg,
            is_keyframe: true,
            data: Bytes::from(out),
        })
    }
}

pub fn decode_jpeg_to_rgba(data: &[u8]) -> Result<DecodedVideoFrame> {
    let mut decoder = zune_jpeg::JpegDecoder::new(data);
    let opts = zune_jpeg::zune_core::options::DecoderOptions::default()
        .jpeg_set_out_colorspace(zune_jpeg::zune_core::colorspace::ColorSpace::RGBA);
    decoder.set_options(opts);
    let rgba = decoder
        .decode()
        .map_err(|e| anyhow!("jpeg decode failed: {e:?}"))?;
    let info = decoder
        .info()
        .ok_or_else(|| anyhow!("jpeg decoder missing frame dimensions"))?;
    Ok(DecodedVideoFrame {
        width: info.width as u32,
        height: info.height as u32,
        rgba,
    })
}

/// High-level encoder supporting Windows Media Foundation Hardware H.264 + Adaptive JPEG fallback.
pub struct AutoVideoEncoder {
    preference: VideoEncoderPreference,
    bitrate_kbps: u32,
    fps: u8,
    jpeg: AdaptiveJpegEncoder,
    #[cfg(target_os = "windows")]
    mf_h264: Option<win_mf::MfH264Encoder>,
    #[cfg(target_os = "windows")]
    mf_failed: bool,
    #[cfg(target_os = "windows")]
    mf_error: Option<String>,
    force_keyframe_next: bool,
}

impl AutoVideoEncoder {
    pub fn new(preference: VideoEncoderPreference, bitrate_kbps: u32, fps: u8) -> Self {
        Self {
            preference,
            bitrate_kbps,
            fps: fps.max(1),
            jpeg: AdaptiveJpegEncoder::new(bitrate_kbps, fps),
            #[cfg(target_os = "windows")]
            mf_h264: None,
            #[cfg(target_os = "windows")]
            mf_failed: false,
            #[cfg(target_os = "windows")]
            mf_error: None,
            force_keyframe_next: true,
        }
    }

    pub fn request_keyframe(&mut self) {
        self.force_keyframe_next = true;
    }

    pub fn set_profile(&mut self, bitrate_kbps: u32, fps: u8) {
        self.bitrate_kbps = bitrate_kbps.max(300);
        self.fps = fps.max(1);
        self.jpeg.set_profile(self.bitrate_kbps, self.fps);
        #[cfg(target_os = "windows")]
        {
            // Recreate MFT on profile change cleanly on next frame
            self.mf_h264 = None;
        }
    }

    pub fn last_hw_error(&self) -> Option<&str> {
        #[cfg(target_os = "windows")]
        {
            self.mf_error.as_deref()
        }
        #[cfg(not(target_os = "windows"))]
        {
            None
        }
    }

    pub fn active_codec_name(&self) -> &'static str {
        #[cfg(target_os = "windows")]
        {
            if let Some(ref enc) = self.mf_h264 {
                return enc.name();
            }
        }
        "Adaptive JPEG (Pure Rust)"
    }

    pub fn encode(&mut self, frame: &CapturedFrame) -> Result<Option<EncodedVideoPacket>> {
        let want_h264 = matches!(
            self.preference,
            VideoEncoderPreference::Auto | VideoEncoderPreference::H264Hardware
        );

        #[cfg(target_os = "windows")]
        if want_h264 && !self.mf_failed {
            let needs_init = match &self.mf_h264 {
                Some(enc) => enc.width() != frame.width || enc.height() != frame.height,
                None => true,
            };
            if needs_init {
                match win_mf::MfH264Encoder::new(
                    frame.width,
                    frame.height,
                    self.fps as u32,
                    self.bitrate_kbps * 1000,
                ) {
                    Ok(enc) => {
                        info!(
                            backend = enc.name(),
                            w = frame.width,
                            h = frame.height,
                            bitrate_kbps = self.bitrate_kbps,
                            "initialized Media Foundation H.264 encoder"
                        );
                        self.mf_h264 = Some(enc);
                    }
                    Err(err) => {
                        warn!(%err, "Media Foundation H.264 encoder unavailable; falling back to Adaptive JPEG");
                        self.mf_error = Some(err.to_string());
                        self.mf_failed = true;
                        self.mf_h264 = None;
                    }
                }
            }

            if let Some(ref mut enc) = self.mf_h264 {
                let force_idr = std::mem::take(&mut self.force_keyframe_next);
                match enc.encode(frame, force_idr) {
                    Ok(Some(pkt)) => return Ok(Some(pkt)),
                    Ok(None) => return Ok(None),
                    Err(err) => {
                        warn!(%err, "Media Foundation H.264 encode failed; falling back to Adaptive JPEG");
                        self.mf_error = Some(err.to_string());
                        self.mf_failed = true;
                        self.mf_h264 = None;
                    }
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = want_h264;

        self.force_keyframe_next = false;
        self.jpeg.encode(frame).map(Some)
    }
}

/// High-level decoder dispatching H.264 (Windows Media Foundation) / JPEG / RawRgba seamlessly.
pub struct AutoVideoDecoder {
    #[cfg(target_os = "windows")]
    mf_h264: Option<win_mf::MfH264Decoder>,
}

impl Default for AutoVideoDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl AutoVideoDecoder {
    pub fn new() -> Self {
        Self {
            #[cfg(target_os = "windows")]
            mf_h264: None,
        }
    }

    pub fn decode(
        &mut self,
        codec: VideoCodec,
        payload: &[u8],
    ) -> Result<Option<DecodedVideoFrame>> {
        match codec {
            VideoCodec::Jpeg => decode_jpeg_to_rgba(payload).map(Some),
            VideoCodec::H264 => {
                #[cfg(target_os = "windows")]
                {
                    if self.mf_h264.is_none() {
                        self.mf_h264 = Some(win_mf::MfH264Decoder::new()?);
                    }
                    self.mf_h264.as_mut().unwrap().decode(payload)
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let _ = payload;
                    bail!("H.264 hardware decoding is currently implemented on Windows Media Foundation; switch encoder to AdaptiveJpeg for cross-OS decoding")
                }
            }
            VideoCodec::RawRgba => {
                if payload.len() < 8 {
                    bail!("RawRgba frame missing 8-byte header");
                }
                let w = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                let h = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                let expected = (w as usize) * (h as usize) * 4;
                if payload.len() - 8 != expected {
                    bail!("RawRgba size mismatch");
                }
                Ok(Some(DecodedVideoFrame {
                    width: w,
                    height: h,
                    rgba: payload[8..].to_vec(),
                }))
            }
            other => bail!("unsupported video codec: {other:?}"),
        }
    }
}

/// Fast BT.601 RGBA8888 -> NV12 converter (even width & height).
pub fn rgba_to_nv12(rgba: &[u8], width: usize, height: usize, out: &mut Vec<u8>) {
    let y_len = width * height;
    let uv_len = y_len / 2;
    out.resize(y_len + uv_len, 0);

    let (y_plane, uv_plane) = out.split_at_mut(y_len);

    for y in 0..height {
        let row = y * width;
        for x in 0..width {
            let i = (row + x) * 4;
            let r = rgba[i] as i32;
            let g = rgba[i + 1] as i32;
            let b = rgba[i + 2] as i32;
            let yv = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
            y_plane[row + x] = yv.clamp(0, 255) as u8;
        }
    }

    let uv_w = width / 2;
    for by in 0..(height / 2) {
        let sy = by * 2;
        for bx in 0..uv_w {
            let sx = bx * 2;
            let i = (sy * width + sx) * 4;
            let r = rgba[i] as i32;
            let g = rgba[i + 1] as i32;
            let b = rgba[i + 2] as i32;
            let u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
            let uv_idx = (by * uv_w + bx) * 2;
            uv_plane[uv_idx] = u.clamp(0, 255) as u8;
            uv_plane[uv_idx + 1] = v.clamp(0, 255) as u8;
        }
    }
}

/// Fast BT.601 NV12 -> RGBA8888 converter.
pub fn nv12_to_rgba(nv12: &[u8], width: usize, height: usize, stride: usize) -> Vec<u8> {
    let mut rgba = vec![255u8; width * height * 4];
    let uv_offset = stride * height;
    if nv12.len() < uv_offset + stride * (height / 2) {
        return rgba;
    }

    for y in 0..height {
        let y_row = y * stride;
        let uv_row = uv_offset + (y / 2) * stride;
        let dst_row = y * width * 4;
        for x in 0..width {
            let yv = (nv12[y_row + x] as i32 - 16).max(0);
            let uv_idx = uv_row + (x & !1);
            let u = nv12[uv_idx] as i32 - 128;
            let v = nv12[uv_idx + 1] as i32 - 128;

            let c = 298 * yv;
            let r = (c + 409 * v + 128) >> 8;
            let g = (c - 100 * u - 208 * v + 128) >> 8;
            let b = (c + 516 * u + 128) >> 8;

            let di = dst_row + x * 4;
            rgba[di] = r.clamp(0, 255) as u8;
            rgba[di + 1] = g.clamp(0, 255) as u8;
            rgba[di + 2] = b.clamp(0, 255) as u8;
            rgba[di + 3] = 255;
        }
    }
    rgba
}

#[cfg(target_os = "windows")]
mod win_mf {
    use super::{nv12_to_rgba, rgba_to_nv12, DecodedVideoFrame, EncodedVideoPacket};
    use crate::capture::CapturedFrame;
    use anyhow::{anyhow, Result};
    use bytes::Bytes;
    use p2p_proto::app::VideoCodec;
    use std::sync::Once;
    use windows::core::{Interface, GUID};
    use windows::Win32::Media::MediaFoundation::{
        IMFActivate, IMFMediaBuffer, IMFMediaEventGenerator, IMFTransform, MFCreateMediaType,
        MFCreateMemoryBuffer, MFCreateSample, MFStartup, MFTEnumEx, MFMediaType_Video,
        MFSTARTUP_NOSOCKET, MFVideoFormat_H264, MFVideoFormat_NV12,
        METransformHaveOutput, METransformNeedInput, MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS,
        MF_E_NO_EVENTS_AVAILABLE, MF_EVENT_FLAG_NO_WAIT,
        MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE,
        MF_E_TRANSFORM_TYPE_NOT_SET, MF_MT_AVG_BITRATE, MF_MT_DEFAULT_STRIDE,
        MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE,
        MF_MT_MINIMUM_DISPLAY_APERTURE, MFVideoArea,
        MF_MT_MPEG2_PROFILE, MF_MT_SUBTYPE, MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK,
        MF_VERSION, MFT_CATEGORY_VIDEO_DECODER, MFT_CATEGORY_VIDEO_ENCODER,
        MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_LOCALMFT,
        MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT, MFT_MESSAGE_COMMAND_FLUSH,
        MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
        MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_INFO, MFT_REGISTER_TYPE_INFO,
    };
    use windows::Win32::System::Com::{
        CoInitializeEx, CoTaskMemFree, COINIT_MULTITHREADED,
    };

    const MF_VIDEO_INTERLACE_PROGRESSIVE: u32 = 2;
    const H264_PROFILE_BASELINE: u32 = 66;
    const MFSAMPLE_EXTENSION_CLEAN_POINT: GUID =
        GUID::from_u128(0x9cdf01d8_a0f0_43ba_b077_eaa06cbd728a);
    // CODECAPI_AVLowLatencyMode: enables zero-buffering 1-in-1-out real-time remote desktop mode
    const CODECAPI_AVLOW_LATENCY_MODE: GUID =
        GUID::from_u128(0x9c27891a_ed7a_40e1_88e8_b22727a024ee);

    static MF_INIT: Once = Once::new();

    fn ensure_mf_started() {
        MF_INIT.call_once(|| unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let _ = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
        });
    }

    fn pack_u64(hi: u32, lo: u32) -> u64 {
        ((hi as u64) << 32) | (lo as u64)
    }

    fn unpack_u64(v: u64) -> (u32, u32) {
        ((v >> 32) as u32, (v & 0xFFFF_FFFF) as u32)
    }

    fn activate_mft(
        category: GUID,
        input_sub: GUID,
        output_sub: GUID,
    ) -> Result<(IMFTransform, bool)> {
        ensure_mf_started();
        unsafe {
            let in_info = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: input_sub,
            };
            let out_info = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: output_sub,
            };

            // Try hardware MFT (NVENC / Intel QSV / AMD AMF) first, then sync MFT
            for (flags, is_hw) in [
                (
                    MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                    true,
                ),
                (
                    MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                    false,
                ),
            ] {
                let mut pp_activate: *mut Option<IMFActivate> = std::ptr::null_mut();
                let mut count: u32 = 0;
                if MFTEnumEx(
                    category,
                    flags,
                    Some(&in_info),
                    Some(&out_info),
                    &mut pp_activate,
                    &mut count,
                )
                .is_ok()
                    && count > 0
                    && !pp_activate.is_null()
                {
                    let slice = std::slice::from_raw_parts(pp_activate, count as usize);
                    let mut chosen: Option<IMFTransform> = None;
                    for act in slice.iter().flatten() {
                        if let Ok(mft) = act.ActivateObject::<IMFTransform>() {
                            // Unlock async hardware MFTs if MF_TRANSFORM_ASYNC == 1
                            if let Ok(attrs) = mft.GetAttributes() {
                                if attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 {
                                    let _ = attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1);
                                }
                            }
                            chosen = Some(mft);
                            break;
                        }
                    }
                    CoTaskMemFree(Some(pp_activate as *const _));
                    if let Some(mft) = chosen {
                        return Ok((mft, is_hw));
                    }
                }
            }
            Err(anyhow!("no Media Foundation H.264 MFT found"))
        }
    }

    fn activate_sync_mft(
        category: GUID,
        input_sub: GUID,
        output_sub: GUID,
    ) -> Result<(IMFTransform, bool)> {
        ensure_mf_started();
        unsafe {
            let in_info = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: input_sub,
            };
            let out_info = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: output_sub,
            };
            let mut pp_activate: *mut Option<IMFActivate> = std::ptr::null_mut();
            let mut count: u32 = 0;
            MFTEnumEx(
                category,
                MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                Some(&in_info),
                Some(&out_info),
                &mut pp_activate,
                &mut count,
            )?;
            if count == 0 || pp_activate.is_null() {
                return Err(anyhow!("no synchronous Media Foundation MFT found"));
            }
            let slice = std::slice::from_raw_parts(pp_activate, count as usize);
            let mut chosen = None;
            for act in slice.iter().flatten() {
                if let Ok(mft) = act.ActivateObject::<IMFTransform>() {
                    chosen = Some(mft);
                    break;
                }
            }
            CoTaskMemFree(Some(pp_activate as *const _));
            chosen
                .map(|m| (m, false))
                .ok_or_else(|| anyhow!("failed to activate synchronous MFT"))
        }
    }

    pub struct MfH264Encoder {
        mft: IMFTransform,
        event_gen: Option<IMFMediaEventGenerator>,
        input_tokens: usize,
        width: u32,
        height: u32,
        fps: u32,
        frame_idx: u64,
        nv12_buf: Vec<u8>,
        is_hw: bool,
    }

    impl MfH264Encoder {
        pub fn new(width: u32, height: u32, fps: u32, bitrate_bps: u32) -> Result<Self> {
            let (mft, is_hw) = activate_mft(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFVideoFormat_NV12,
                MFVideoFormat_H264,
            )?;

            unsafe {
                let out_type = MFCreateMediaType()?;
                out_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                out_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
                out_type.SetUINT32(&MF_MT_AVG_BITRATE, bitrate_bps)?;
                out_type.SetUINT32(&MF_MT_INTERLACE_MODE, MF_VIDEO_INTERLACE_PROGRESSIVE)?;
                out_type.SetUINT64(&MF_MT_FRAME_SIZE, pack_u64(width, height))?;
                out_type.SetUINT64(&MF_MT_FRAME_RATE, pack_u64(fps, 1))?;
                out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, H264_PROFILE_BASELINE)?;
                mft.SetOutputType(0, &out_type, 0)?;

                let in_type = MFCreateMediaType()?;
                in_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                in_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)?;
                in_type.SetUINT32(&MF_MT_INTERLACE_MODE, MF_VIDEO_INTERLACE_PROGRESSIVE)?;
                in_type.SetUINT64(&MF_MT_FRAME_SIZE, pack_u64(width, height))?;
                in_type.SetUINT64(&MF_MT_FRAME_RATE, pack_u64(fps, 1))?;
                mft.SetInputType(0, &in_type, 0)?;

                if let Ok(attrs) = mft.GetAttributes() {
                    let _ = attrs.SetUINT32(&CODECAPI_AVLOW_LATENCY_MODE, 1);
                }
                mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
                mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
            }

            let is_async = unsafe {
                mft.GetAttributes()
                    .ok()
                    .and_then(|a| a.GetUINT32(&MF_TRANSFORM_ASYNC).ok())
                    .unwrap_or(0)
                    != 0
            };
            let event_gen = if is_async {
                mft.cast::<IMFMediaEventGenerator>().ok()
            } else {
                None
            };
            Ok(Self {
                mft,
                event_gen,
                input_tokens: 0,
                width,
                height,
                fps,
                frame_idx: 0,
                nv12_buf: Vec::new(),
                is_hw,
            })
        }

        pub fn width(&self) -> u32 {
            self.width
        }

        pub fn height(&self) -> u32 {
            self.height
        }

        pub fn name(&self) -> &'static str {
            if self.is_hw {
                "Windows MediaFoundation H.264 (HW)"
            } else {
                "Windows MediaFoundation H.264"
            }
        }

        pub fn encode(
            &mut self,
            frame: &CapturedFrame,
            force_keyframe: bool,
        ) -> Result<Option<EncodedVideoPacket>> {
            rgba_to_nv12(
                &frame.rgba,
                self.width as usize,
                self.height as usize,
                &mut self.nv12_buf,
            );

            unsafe {
                if force_keyframe && self.frame_idx > 0 {
                    let _ = self.mft.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
                }

                let sample = MFCreateSample()?;
                let buffer = MFCreateMemoryBuffer(self.nv12_buf.len() as u32)?;
                let mut ptr: *mut u8 = std::ptr::null_mut();
                buffer.Lock(&mut ptr, None, None)?;
                std::ptr::copy_nonoverlapping(self.nv12_buf.as_ptr(), ptr, self.nv12_buf.len());
                buffer.Unlock()?;
                buffer.SetCurrentLength(self.nv12_buf.len() as u32)?;
                sample.AddBuffer(&buffer)?;

                let dur_100ns = 10_000_000i64 / (self.fps.max(1) as i64);
                sample.SetSampleTime(self.frame_idx as i64 * dur_100ns)?;
                sample.SetSampleDuration(dur_100ns)?;
                self.frame_idx += 1;

                if let Some(ev_gen) = self.event_gen.clone() {
                    let mut latest_pkt: Option<EncodedVideoPacket> = None;
                    // 1. Wait until we hold at least one METransformNeedInput token (never dropping extra tokens)
                    while self.input_tokens == 0 {
                        let ev = ev_gen.GetEvent(MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0))?;
                        let ev_type = ev.GetType()?;
                        if ev_type == METransformNeedInput.0 as u32 {
                            self.input_tokens += 1;
                        } else if ev_type == METransformHaveOutput.0 as u32 {
                            if let Some(pkt) = self.drain_output()? {
                                latest_pkt = Some(pkt);
                            }
                        }
                    }
                    // 2. Feed this frame using one token
                    self.mft.ProcessInput(0, &sample, 0)?;
                    self.input_tokens -= 1;

                    // 3. Non-blocking drain of any ready output or additional NeedInput tokens
                    for _ in 0..16 {
                        match ev_gen.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                            Ok(ev) => {
                                let ev_type = ev.GetType()?;
                                if ev_type == METransformNeedInput.0 as u32 {
                                    self.input_tokens += 1;
                                } else if ev_type == METransformHaveOutput.0 as u32 {
                                    if let Some(pkt) = self.drain_output()? {
                                        latest_pkt = Some(pkt);
                                    }
                                }
                            }
                            Err(err) if err.code() == MF_E_NO_EVENTS_AVAILABLE => break,
                            Err(err) => return Err(err.into()),
                        }
                    }
                    Ok(latest_pkt)
                } else {
                    self.mft.ProcessInput(0, &sample, 0)?;
                    self.drain_output()
                }
            }
        }

        unsafe fn drain_output(&mut self) -> Result<Option<EncodedVideoPacket>> {
            let stream_info: MFT_OUTPUT_STREAM_INFO = self.mft.GetOutputStreamInfo(0)?;
            let provides_samples = (stream_info.dwFlags & 0x100) != 0 || (stream_info.dwFlags & 0x200) != 0;

            let out_sample = if provides_samples {
                None
            } else {
                let s = MFCreateSample()?;
                let cap = stream_info.cbSize.max(512 * 1024);
                let b = MFCreateMemoryBuffer(cap)?;
                s.AddBuffer(&b)?;
                Some(s)
            };

            let mut out_buf = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: std::mem::ManuallyDrop::new(out_sample),
                dwStatus: 0,
                pEvents: std::mem::ManuallyDrop::new(None),
            }];
            let mut status = 0u32;

            let hr = self.mft.ProcessOutput(0, &mut out_buf, &mut status);
            let sample_opt = std::mem::ManuallyDrop::into_inner(out_buf[0].pSample.clone());
            let _events_opt = std::mem::ManuallyDrop::into_inner(out_buf[0].pEvents.clone());

            if let Err(err) = hr {
                if err.code() == MF_E_TRANSFORM_STREAM_CHANGE {
                    if let Ok(mt) = self.mft.GetOutputAvailableType(0, 0) {
                        self.mft.SetOutputType(0, &mt, 0)?;
                        if self.event_gen.is_some() {
                            return Ok(None);
                        }
                        return self.drain_output();
                    }
                }
                if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT {
                    return Ok(None);
                }
                return Err(anyhow!("MF H.264 ProcessOutput failed: {err}"));
            }

            let Some(sample) = sample_opt else {
                return Ok(None);
            };
            let is_keyframe = sample
                .GetUINT32(&MFSAMPLE_EXTENSION_CLEAN_POINT)
                .map(|v| v != 0)
                .unwrap_or(false);
            let buf: IMFMediaBuffer = sample.ConvertToContiguousBuffer()?;
            let mut ptr: *mut u8 = std::ptr::null_mut();
            let mut cur_len: u32 = 0;
            buf.Lock(&mut ptr, None, Some(&mut cur_len))?;
            let bytes = std::slice::from_raw_parts(ptr, cur_len as usize).to_vec();
            buf.Unlock()?;

            if bytes.is_empty() {
                return Ok(None);
            }

            Ok(Some(EncodedVideoPacket {
                codec: VideoCodec::H264,
                is_keyframe,
                data: Bytes::from(bytes),
            }))
        }
    }

    pub struct MfH264Decoder {
        mft: IMFTransform,
        coded_width: u32,
        coded_height: u32,
        display_width: u32,
        display_height: u32,
        stride: u32,
        frame_idx: u64,
    }

    impl MfH264Decoder {
        pub fn new() -> Result<Self> {
            let (mft, _is_hw) = activate_sync_mft(
                MFT_CATEGORY_VIDEO_DECODER,
                MFVideoFormat_H264,
                MFVideoFormat_NV12,
            )?;

            unsafe {
                let in_type = MFCreateMediaType()?;
                in_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                in_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
                mft.SetInputType(0, &in_type, 0)?;

                let out_type = MFCreateMediaType()?;
                out_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                out_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)?;
                let _ = mft.SetOutputType(0, &out_type, 0);

                if let Ok(attrs) = mft.GetAttributes() {
                    let _ = attrs.SetUINT32(&CODECAPI_AVLOW_LATENCY_MODE, 1);
                }
                mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
                mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
            }

            Ok(Self {
                mft,
                coded_width: 1280,
                coded_height: 720,
                display_width: 1280,
                display_height: 720,
                stride: 1280,
                frame_idx: 0,
            })
        }

        pub fn decode(&mut self, annex_b: &[u8]) -> Result<Option<DecodedVideoFrame>> {
            unsafe {
                let sample = MFCreateSample()?;
                let buf = MFCreateMemoryBuffer(annex_b.len() as u32)?;
                let mut ptr: *mut u8 = std::ptr::null_mut();
                buf.Lock(&mut ptr, None, None)?;
                std::ptr::copy_nonoverlapping(annex_b.as_ptr(), ptr, annex_b.len());
                buf.Unlock()?;
                buf.SetCurrentLength(annex_b.len() as u32)?;
                sample.AddBuffer(&buf)?;
                sample.SetSampleTime(self.frame_idx as i64 * 333_333)?;
                self.frame_idx += 1;

                self.mft.ProcessInput(0, &sample, 0)?;

                for _ in 0..4 {
                    match self.try_read_output() {
                        Ok(Some(frame)) => return Ok(Some(frame)),
                        Ok(None) => return Ok(None),
                        Err(StreamChanged) => {
                            self.reconfigure_output_type()?;
                        }
                        Err(Other(e)) => return Err(e),
                    }
                }
                Ok(None)
            }
        }

        unsafe fn reconfigure_output_type(&mut self) -> Result<()> {
            for idx in 0..16 {
                let Ok(mt) = self.mft.GetOutputAvailableType(0, idx) else {
                    break;
                };
                if mt.GetGUID(&MF_MT_SUBTYPE).ok() == Some(MFVideoFormat_NV12) {
                    self.mft.SetOutputType(0, &mt, 0)?;
                    self.update_dimensions_from_mt(&mt);
                    return Ok(());
                }
            }
            Err(anyhow!("H.264 decoder did not offer NV12 output type"))
        }

        unsafe fn try_read_output(
            &mut self,
        ) -> std::result::Result<Option<DecodedVideoFrame>, DecodeOutputErr> {
            let stream_info: MFT_OUTPUT_STREAM_INFO = match self.mft.GetOutputStreamInfo(0) {
                Ok(si) => si,
                Err(e) if e.code() == MF_E_TRANSFORM_TYPE_NOT_SET => {
                    return Err(DecodeOutputErr::StreamChanged);
                }
                Err(e) => return Err(DecodeOutputErr::Other(e.into())),
            };
            let provides = (stream_info.dwFlags & 0x100) != 0 || (stream_info.dwFlags & 0x200) != 0;

            let out_sample = if provides {
                None
            } else {
                let s = MFCreateSample().map_err(|e| DecodeOutputErr::Other(e.into()))?;
                let cap = stream_info
                    .cbSize
                    .max((self.coded_width * self.coded_height * 3 / 2).max(1920 * 1088 * 2));
                let b = MFCreateMemoryBuffer(cap).map_err(|e| DecodeOutputErr::Other(e.into()))?;
                s.AddBuffer(&b)
                    .map_err(|e| DecodeOutputErr::Other(e.into()))?;
                Some(s)
            };

            let mut out_buf = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: std::mem::ManuallyDrop::new(out_sample),
                dwStatus: 0,
                pEvents: std::mem::ManuallyDrop::new(None),
            }];
            let mut status = 0u32;

            let hr = self.mft.ProcessOutput(0, &mut out_buf, &mut status);
            let sample_opt = std::mem::ManuallyDrop::into_inner(out_buf[0].pSample.clone());
            let _events_opt = std::mem::ManuallyDrop::into_inner(out_buf[0].pEvents.clone());

            if let Err(err) = hr {
                if err.code() == MF_E_TRANSFORM_STREAM_CHANGE
                    || err.code() == MF_E_TRANSFORM_TYPE_NOT_SET
                {
                    return Err(DecodeOutputErr::StreamChanged);
                }
                if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT {
                    return Ok(None);
                }
                return Err(DecodeOutputErr::Other(anyhow!(
                    "MF H.264 decode ProcessOutput failed: {err}"
                )));
            }

            let Some(sample) = sample_opt else {
                return Ok(None);
            };
            if let Ok(cur_mt) = self.mft.GetOutputCurrentType(0) {
                self.update_dimensions_from_mt(&cur_mt);
            }

            let buf: IMFMediaBuffer = sample
                .ConvertToContiguousBuffer()
                .map_err(|e| DecodeOutputErr::Other(e.into()))?;
            let mut ptr: *mut u8 = std::ptr::null_mut();
            let mut cur_len: u32 = 0;
            buf.Lock(&mut ptr, None, Some(&mut cur_len))
                .map_err(|e| DecodeOutputErr::Other(e.into()))?;
            let nv12 = std::slice::from_raw_parts(ptr, cur_len as usize).to_vec();
            buf.Unlock().map_err(|e| DecodeOutputErr::Other(e.into()))?;

            let coded_h = self.coded_height as usize;
            let disp_w = self.display_width as usize;
            let disp_h = self.display_height as usize;
            let stride = (self.stride as usize).max(self.coded_width as usize);
            let uv_offset = stride * coded_h;
            let rgba = nv12_to_rgba_cropped(&nv12, disp_w, disp_h, stride, uv_offset);

            Ok(Some(DecodedVideoFrame {
                width: self.display_width,
                height: self.display_height,
                rgba,
            }))
        }
    }

    impl MfH264Decoder {
        unsafe fn update_dimensions_from_mt(
            &mut self,
            mt: &windows::Win32::Media::MediaFoundation::IMFMediaType,
        ) {
            if let Ok(sz) = mt.GetUINT64(&MF_MT_FRAME_SIZE) {
                let (w, h) = unpack_u64(sz);
                if w > 0 && h > 0 {
                    self.coded_width = w;
                    self.coded_height = h;
                    self.display_width = w;
                    self.display_height = h;
                    self.stride = w;
                }
            }
            if let Ok(s) = mt.GetUINT32(&MF_MT_DEFAULT_STRIDE) {
                let s_abs = (s as i32).unsigned_abs();
                if s_abs >= self.coded_width {
                    self.stride = s_abs;
                }
            }
            let mut area_bytes = [0u8; std::mem::size_of::<MFVideoArea>()];
            if mt
                .GetBlob(&MF_MT_MINIMUM_DISPLAY_APERTURE, &mut area_bytes, None)
                .is_ok()
            {
                let area = std::ptr::read_unaligned(area_bytes.as_ptr() as *const MFVideoArea);
                if area.Area.cx > 0 && area.Area.cy > 0 {
                    self.display_width = (area.Area.cx as u32).min(self.coded_width);
                    self.display_height = (area.Area.cy as u32).min(self.coded_height);
                }
            }
        }
    }

    fn nv12_to_rgba_cropped(
        nv12: &[u8],
        disp_w: usize,
        disp_h: usize,
        stride: usize,
        uv_offset: usize,
    ) -> Vec<u8> {
        let mut rgba = vec![255u8; disp_w * disp_h * 4];
        if nv12.len() < uv_offset + stride * (disp_h / 2) {
            return nv12_to_rgba(nv12, disp_w, disp_h, stride);
        }
        for y in 0..disp_h {
            let y_row = y * stride;
            let uv_row = uv_offset + (y / 2) * stride;
            let dst_row = y * disp_w * 4;
            for x in 0..disp_w {
                let yv = (nv12[y_row + x] as i32 - 16).max(0);
                let uv_idx = uv_row + (x & !1);
                let u = nv12[uv_idx] as i32 - 128;
                let v = nv12[uv_idx + 1] as i32 - 128;

                let c = 298 * yv;
                let r = (c + 409 * v + 128) >> 8;
                let g = (c - 100 * u - 208 * v + 128) >> 8;
                let b = (c + 516 * u + 128) >> 8;

                let di = dst_row + x * 4;
                rgba[di] = r.clamp(0, 255) as u8;
                rgba[di + 1] = g.clamp(0, 255) as u8;
                rgba[di + 2] = b.clamp(0, 255) as u8;
                rgba[di + 3] = 255;
            }
        }
        rgba
    }

    enum DecodeOutputErr {
        StreamChanged,
        Other(anyhow::Error),
    }
    use DecodeOutputErr::{Other, StreamChanged};
}
