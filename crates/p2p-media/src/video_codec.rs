use crate::capture::{CapturedFrame, DxgiDeviceContext, GpuNv12Frame};
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use p2p_proto::app::VideoCodec;
#[cfg(target_os = "windows")]
use tracing::{info, warn};

/// Preferred video encoder backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoEncoderPreference {
    /// Prefer Windows Media Foundation Hardware H.264 (with automatic SW H.264 -> JPEG fallback).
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

/// Adaptive pure-Rust JPEG encoder (supports direct BGRA input without RGB swizzle).
pub struct AdaptiveJpegEncoder {
    quality: u8,
    target_max_bytes: usize,
}

impl AdaptiveJpegEncoder {
    pub fn new(target_bitrate_kbps: u32, fps: u8) -> Self {
        let budget = ((target_bitrate_kbps as usize * 1000 / 8) / (fps.max(1) as usize))
            .clamp(12_000, 65_000);
        Self {
            quality: 62,
            target_max_bytes: budget,
        }
    }

    pub fn set_profile(&mut self, target_bitrate_kbps: u32, fps: u8) {
        self.target_max_bytes = ((target_bitrate_kbps as usize * 1000 / 8)
            / (fps.max(1) as usize))
            .clamp(12_000, 65_000);
    }

    fn encode_with_color(
        &mut self,
        pixels: &[u8],
        width: u32,
        height: u32,
        color: jpeg_encoder::ColorType,
    ) -> Result<EncodedVideoPacket> {
        let mut out = Vec::with_capacity(self.target_max_bytes.min(96 * 1024));
        let enc = jpeg_encoder::Encoder::new(&mut out, self.quality);
        enc.encode(pixels, width as u16, height as u16, color)
            .map_err(|e| anyhow!("jpeg encode failed: {e}"))?;

        // Fast proportional quality controller to converge within a few frames.
        if out.len() > self.target_max_bytes && self.quality > 25 {
            let step = if out.len() > self.target_max_bytes * 2 {
                10
            } else {
                5
            };
            self.quality = self.quality.saturating_sub(step).max(25);
        } else if out.len() * 4 < self.target_max_bytes * 3 && self.quality < 82 {
            self.quality = (self.quality + 2).min(82);
        }

        Ok(EncodedVideoPacket {
            codec: VideoCodec::Jpeg,
            is_keyframe: true,
            data: Bytes::from(out),
        })
    }

    pub fn encode(&mut self, frame: &CapturedFrame) -> Result<EncodedVideoPacket> {
        self.encode_with_color(
            &frame.rgba,
            frame.width,
            frame.height,
            jpeg_encoder::ColorType::Rgba,
        )
    }

    pub fn encode_bgra(
        &mut self,
        width: u32,
        height: u32,
        bgra: &[u8],
    ) -> Result<EncodedVideoPacket> {
        self.encode_with_color(bgra, width, height, jpeg_encoder::ColorType::Bgra)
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

/// High-level encoder supporting Windows Media Foundation Hardware/Software H.264 + Adaptive JPEG fallback.
pub struct AutoVideoEncoder {
    preference: VideoEncoderPreference,
    bitrate_kbps: u32,
    fps: u8,
    jpeg: AdaptiveJpegEncoder,
    #[cfg(target_os = "windows")]
    dxgi_ctx: Option<DxgiDeviceContext>,
    #[cfg(target_os = "windows")]
    d3d11_failed: bool,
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
            bitrate_kbps: bitrate_kbps.max(300),
            fps: fps.max(1),
            jpeg: AdaptiveJpegEncoder::new(bitrate_kbps, fps),
            #[cfg(target_os = "windows")]
            dxgi_ctx: None,
            #[cfg(target_os = "windows")]
            d3d11_failed: false,
            #[cfg(target_os = "windows")]
            mf_h264: None,
            #[cfg(target_os = "windows")]
            mf_failed: false,
            #[cfg(target_os = "windows")]
            mf_error: None,
            force_keyframe_next: true,
        }
    }

    /// Attaches the shared DXGI/D3D11 `IMFDXGIDeviceManager` so HW H.264 MFTs run in
    /// full GPU-resident zero-copy mode (`VideoProcessorBlt -> MFCreateDXGISurfaceBuffer`).
    pub fn attach_dxgi_manager(&mut self, ctx: DxgiDeviceContext) {
        #[cfg(target_os = "windows")]
        {
            self.dxgi_ctx = Some(ctx);
            self.d3d11_failed = false;
            self.mf_failed = false;
            self.mf_h264 = None;
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = ctx;
        }
    }

    /// Returns `true` if the encoder can consume GPU-resident NV12 textures directly (zero PCIe readback).
    pub fn wants_gpu_nv12(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            let want_h264 = matches!(
                self.preference,
                VideoEncoderPreference::Auto | VideoEncoderPreference::H264Hardware
            );
            if !want_h264 || self.mf_failed || self.d3d11_failed || self.dxgi_ctx.is_none() {
                return false;
            }
            match &self.mf_h264 {
                Some(enc) => enc.is_d3d11_zero_copy(),
                None => true,
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    pub fn request_keyframe(&mut self) {
        self.force_keyframe_next = true;
    }

    pub fn set_bitrate(&mut self, bitrate_kbps: u32) {
        let clamped = bitrate_kbps.clamp(300, 25_000);
        if clamped == self.bitrate_kbps {
            return;
        }
        self.bitrate_kbps = clamped;
        self.jpeg.set_profile(self.bitrate_kbps, self.fps);
        #[cfg(target_os = "windows")]
        if let Some(ref mut enc) = self.mf_h264 {
            enc.set_bitrate(self.bitrate_kbps * 1000);
        }
    }

    pub fn set_profile(&mut self, bitrate_kbps: u32, fps: u8) {
        let new_kbps = bitrate_kbps.clamp(300, 25_000);
        let new_fps = fps.max(1);
        let fps_changed = new_fps != self.fps;
        self.bitrate_kbps = new_kbps;
        self.fps = new_fps;
        self.jpeg.set_profile(self.bitrate_kbps, self.fps);
        #[cfg(target_os = "windows")]
        {
            if fps_changed {
                self.mf_h264 = None;
                self.mf_failed = false;
            } else if let Some(ref mut enc) = self.mf_h264 {
                enc.set_bitrate(self.bitrate_kbps * 1000);
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = fps_changed;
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

    /// Encodes a GPU-resident BT.709 NV12 texture directly via `MFCreateDXGISurfaceBuffer`
    /// (zero PCIe readback, zero CPU pixel conversion). Returns `Ok(vec![])` and disables GPU-direct
    /// mode automatically if the active MFT does not accept D3D11 surface samples.
    pub fn encode_gpu_nv12_packets(
        &mut self,
        frame: &GpuNv12Frame,
    ) -> Result<Vec<EncodedVideoPacket>> {
        #[cfg(target_os = "windows")]
        {
            if !self.wants_gpu_nv12() {
                return Ok(Vec::new());
            }
            self.ensure_mf_initialized(frame.width, frame.height);
            let Some(ref mut enc) = self.mf_h264 else {
                self.d3d11_failed = true;
                return Ok(Vec::new());
            };
            if !enc.is_d3d11_zero_copy() {
                self.d3d11_failed = true;
                return Ok(Vec::new());
            }
            let force_idr = std::mem::take(&mut self.force_keyframe_next);
            match enc.encode_d3d11_nv12(&frame.texture, force_idr) {
                Ok(pkts) => return Ok(pkts),
                Err(err) => {
                    warn!(%err, "D3D11 zero-copy H.264 encode failed; falling back to GPU-scaled staging H.264/JPEG");
                    self.mf_error = Some(err.to_string());
                    self.d3d11_failed = true;
                    self.mf_h264 = None;
                    return Ok(Vec::new());
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = frame;
            Ok(Vec::new())
        }
    }

    /// Encodes a tightly-packed BGRA8888 frame (zero RGBA swizzle) and returns all emitted packets.
    pub fn encode_bgra_packets(
        &mut self,
        width: u32,
        height: u32,
        bgra: &[u8],
    ) -> Result<Vec<EncodedVideoPacket>> {
        let want_h264 = matches!(
            self.preference,
            VideoEncoderPreference::Auto | VideoEncoderPreference::H264Hardware
        );

        #[cfg(target_os = "windows")]
        if want_h264 && !self.mf_failed {
            self.ensure_mf_initialized(width, height);
            if let Some(ref mut enc) = self.mf_h264 {
                let force_idr = std::mem::take(&mut self.force_keyframe_next);
                match enc.encode_bgra(bgra, force_idr) {
                    Ok(pkts) => return Ok(pkts),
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
        Ok(vec![self.jpeg.encode_bgra(width, height, bgra)?])
    }

    /// Encodes an RGBA8888 `CapturedFrame`, returning the latest packet if one is ready.
    pub fn encode(&mut self, frame: &CapturedFrame) -> Result<Option<EncodedVideoPacket>> {
        let want_h264 = matches!(
            self.preference,
            VideoEncoderPreference::Auto | VideoEncoderPreference::H264Hardware
        );

        #[cfg(target_os = "windows")]
        if want_h264 && !self.mf_failed {
            self.ensure_mf_initialized(frame.width, frame.height);
            if let Some(ref mut enc) = self.mf_h264 {
                let force_idr = std::mem::take(&mut self.force_keyframe_next);
                match enc.encode_rgba(&frame.rgba, force_idr) {
                    Ok(mut pkts) => return Ok(pkts.pop()),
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

    #[cfg(target_os = "windows")]
    fn ensure_mf_initialized(&mut self, width: u32, height: u32) {
        let needs_init = match &self.mf_h264 {
            Some(enc) => enc.width() != width || enc.height() != height,
            None => true,
        };
        if !needs_init {
            return;
        }
        let dxgi_opt = if self.d3d11_failed {
            None
        } else {
            self.dxgi_ctx.as_ref()
        };
        match win_mf::MfH264Encoder::new(
            width,
            height,
            self.fps as u32,
            self.bitrate_kbps * 1000,
            dxgi_opt,
        ) {
            Ok(enc) => {
                info!(
                    backend = enc.name(),
                    w = width,
                    h = height,
                    bitrate_kbps = self.bitrate_kbps,
                    "initialized Media Foundation H.264 encoder"
                );
                self.mf_error = None;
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

    for (dst, px) in y_plane.iter_mut().zip(rgba.chunks_exact(4)) {
        let r = px[0] as i32;
        let g = px[1] as i32;
        let b = px[2] as i32;
        *dst = ((((66 * r + 129 * g + 25 * b + 128) >> 8) + 16).clamp(0, 255)) as u8;
    }

    let row_bytes = width * 4;
    let uv_w = width / 2;
    for by in 0..(height / 2) {
        let src_row = &rgba[(by * 2) * row_bytes..(by * 2 + 1) * row_bytes];
        let dst_row = &mut uv_plane[by * uv_w * 2..(by + 1) * uv_w * 2];
        for (uv, two_px) in dst_row.chunks_exact_mut(2).zip(src_row.chunks_exact(8)) {
            let r = two_px[0] as i32;
            let g = two_px[1] as i32;
            let b = two_px[2] as i32;
            uv[0] = ((((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128).clamp(0, 255)) as u8;
            uv[1] = ((((112 * r - 94 * g - 18 * b + 128) >> 8) + 128).clamp(0, 255)) as u8;
        }
    }
}

/// Fast BT.601 BGRA8888 -> NV12 converter (even width & height, avoids BGRA->RGBA intermediate pass).
pub fn bgra_to_nv12(bgra: &[u8], width: usize, height: usize, out: &mut Vec<u8>) {
    let y_len = width * height;
    let uv_len = y_len / 2;
    out.resize(y_len + uv_len, 0);
    let (y_plane, uv_plane) = out.split_at_mut(y_len);

    for (dst, px) in y_plane.iter_mut().zip(bgra.chunks_exact(4)) {
        let b = px[0] as i32;
        let g = px[1] as i32;
        let r = px[2] as i32;
        *dst = ((((66 * r + 129 * g + 25 * b + 128) >> 8) + 16).clamp(0, 255)) as u8;
    }

    let row_bytes = width * 4;
    let uv_w = width / 2;
    for by in 0..(height / 2) {
        let src_row = &bgra[(by * 2) * row_bytes..(by * 2 + 1) * row_bytes];
        let dst_row = &mut uv_plane[by * uv_w * 2..(by + 1) * uv_w * 2];
        for (uv, two_px) in dst_row.chunks_exact_mut(2).zip(src_row.chunks_exact(8)) {
            let b = two_px[0] as i32;
            let g = two_px[1] as i32;
            let r = two_px[2] as i32;
            uv[0] = ((((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128).clamp(0, 255)) as u8;
            uv[1] = ((((112 * r - 94 * g - 18 * b + 128) >> 8) + 128).clamp(0, 255)) as u8;
        }
    }
}

/// Fast BT.601 NV12 -> RGBA8888 converter.
pub fn nv12_to_rgba(nv12: &[u8], width: usize, height: usize, stride: usize) -> Vec<u8> {
    nv12_to_rgba_inner(nv12, width, height, stride, stride * height, false)
}

fn nv12_to_rgba_inner(
    nv12: &[u8],
    disp_w: usize,
    disp_h: usize,
    stride: usize,
    uv_offset: usize,
    is_bt709: bool,
) -> Vec<u8> {
    let mut rgba = vec![255u8; disp_w * disp_h * 4];
    if nv12.len() < uv_offset + stride * (disp_h / 2) || stride < disp_w {
        return rgba;
    }

    // Limited-range 16..235 -> Full RGB: BT.709 vs BT.601 fixed-point coefficients (>> 8)
    let (cr_r, cb_g, cr_g, cb_b) = if is_bt709 {
        (459, -55, -136, 541)
    } else {
        (409, -100, -208, 516)
    };

    for y in 0..disp_h {
        let y_row = &nv12[y * stride..y * stride + disp_w];
        let uv_start = uv_offset + (y / 2) * stride;
        let uv_row = &nv12[uv_start..uv_start + disp_w];
        let dst_row = &mut rgba[y * disp_w * 4..(y + 1) * disp_w * 4];

        for ((y_pair, uv_pair), dst_pair) in y_row
            .chunks_exact(2)
            .zip(uv_row.chunks_exact(2))
            .zip(dst_row.chunks_exact_mut(8))
        {
            let u = uv_pair[0] as i32 - 128;
            let v = uv_pair[1] as i32 - 128;
            let r_off = cr_r * v + 128;
            let g_off = cb_g * u + cr_g * v + 128;
            let b_off = cb_b * u + 128;

            let c0 = 298 * (y_pair[0] as i32 - 16).max(0);
            dst_pair[0] = ((c0 + r_off) >> 8).clamp(0, 255) as u8;
            dst_pair[1] = ((c0 + g_off) >> 8).clamp(0, 255) as u8;
            dst_pair[2] = ((c0 + b_off) >> 8).clamp(0, 255) as u8;
            dst_pair[3] = 255;

            let c1 = 298 * (y_pair[1] as i32 - 16).max(0);
            dst_pair[4] = ((c1 + r_off) >> 8).clamp(0, 255) as u8;
            dst_pair[5] = ((c1 + g_off) >> 8).clamp(0, 255) as u8;
            dst_pair[6] = ((c1 + b_off) >> 8).clamp(0, 255) as u8;
            dst_pair[7] = 255;
        }
    }
    rgba
}

#[cfg(target_os = "windows")]
mod win_mf {
    use super::{
        bgra_to_nv12, nv12_to_rgba, nv12_to_rgba_inner, rgba_to_nv12, DecodedVideoFrame,
        EncodedVideoPacket,
    };
    use crate::capture::DxgiDeviceContext;
    use anyhow::{anyhow, Result};
    use bytes::Bytes;
    use p2p_proto::app::VideoCodec;
    use std::sync::Once;
    use tracing::debug;
    use windows::core::{Interface, GUID, VARIANT};
    use windows::Win32::Graphics::Direct3D11::ID3D11Texture2D;
    use windows::Win32::Media::MediaFoundation::{
        eAVEncCommonRateControlMode_CBR, ICodecAPI, IMF2DBuffer, IMFActivate, IMFDXGIDeviceManager,
        IMFMediaBuffer, IMFMediaEventGenerator, IMFSample, IMFTransform, MFCreateDXGISurfaceBuffer,
        MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video,
        MFNominalRange_16_235, MFStartup, MFTEnumEx, MFVideoArea, MFVideoFormat_H264,
        MFVideoFormat_NV12, MFVideoPrimaries_BT709, MFVideoTransferMatrix_BT709,
        METransformHaveOutput, METransformNeedInput, MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS,
        MFSTARTUP_NOSOCKET, MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT,
        MF_E_TRANSFORM_STREAM_CHANGE, MF_E_TRANSFORM_TYPE_NOT_SET, MF_EVENT_FLAG_NO_WAIT,
        MF_MT_AVG_BITRATE, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE,
        MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_MINIMUM_DISPLAY_APERTURE,
        MF_MT_MPEG2_PROFILE, MF_MT_SUBTYPE, MF_MT_VIDEO_NOMINAL_RANGE, MF_MT_VIDEO_PRIMARIES,
        MF_MT_YUV_MATRIX, MF_SA_D3D11_AWARE, MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK,
        MF_VERSION, MFT_CATEGORY_VIDEO_DECODER, MFT_CATEGORY_VIDEO_ENCODER,
        MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_LOCALMFT,
        MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
        MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER,
        MFT_OUTPUT_STREAM_INFO, MFT_REGISTER_TYPE_INFO, CODECAPI_AVEncCommonMeanBitRate,
        CODECAPI_AVEncCommonRateControlMode, CODECAPI_AVEncMPVDefaultBPictureCount,
        CODECAPI_AVEncMPVGOPSize, CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVLowLatencyMode,
    };
    use windows::Win32::System::Com::{
        CoInitializeEx, CoTaskMemFree, COINIT_MULTITHREADED,
    };

    const MF_VIDEO_INTERLACE_PROGRESSIVE: u32 = 2;
    const H264_PROFILE_BASELINE: u32 = 66;
    const MFSAMPLE_EXTENSION_CLEAN_POINT: GUID =
        GUID::from_u128(0x9cdf01d8_a0f0_43ba_b077_eaa06cbd728a);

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

    /// Enumerates and activates all candidate MFTs (HW first, then local Sync SW) so the caller can
    /// try full media-type negotiation on each one before falling back.
    fn enumerate_candidate_mfts(
        category: GUID,
        input_sub: GUID,
        output_sub: GUID,
    ) -> Vec<(IMFTransform, bool)> {
        ensure_mf_started();
        let mut results = Vec::new();
        unsafe {
            let in_info = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: input_sub,
            };
            let out_info = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: output_sub,
            };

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
                    for act in slice.iter().flatten() {
                        if let Ok(mft) = act.ActivateObject::<IMFTransform>() {
                            if let Ok(attrs) = mft.GetAttributes() {
                                if attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 {
                                    let _ = attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1);
                                }
                            }
                            results.push((mft, is_hw));
                        }
                    }
                    CoTaskMemFree(Some(pp_activate as *const _));
                }
            }
        }
        results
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
        codec_api: Option<ICodecAPI>,
        event_gen: Option<IMFMediaEventGenerator>,
        /// Holds a COM reference to the bound `IMFDXGIDeviceManager` while D3D11 zero-copy mode is active.
        _d3d_manager: Option<IMFDXGIDeviceManager>,
        d3d11_bound: bool,
        input_tokens: usize,
        width: u32,
        height: u32,
        fps: u32,
        frame_idx: u64,
        nv12_buf: Vec<u8>,
        is_hw: bool,
    }

    impl MfH264Encoder {
        pub fn new(
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
            dxgi_ctx: Option<&DxgiDeviceContext>,
        ) -> Result<Self> {
            let candidates = enumerate_candidate_mfts(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFVideoFormat_NV12,
                MFVideoFormat_H264,
            );
            if candidates.is_empty() {
                return Err(anyhow!("no Media Foundation H.264 encoder MFT found"));
            }

            let mut last_err: Option<anyhow::Error> = None;
            for (idx, (mft, is_hw)) in candidates.into_iter().enumerate() {
                match Self::configure_mft(mft, is_hw, width, height, fps, bitrate_bps, dxgi_ctx) {
                    Ok(enc) => return Ok(enc),
                    Err(err) => {
                        debug!(
                            candidate_idx = idx,
                            is_hw,
                            %err,
                            "H.264 MFT candidate failed configuration; trying next"
                        );
                        last_err = Some(err);
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| anyhow!("all Media Foundation H.264 MFTs failed")))
        }

        fn configure_mft(
            mft: IMFTransform,
            is_hw: bool,
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
            dxgi_ctx: Option<&DxgiDeviceContext>,
        ) -> Result<Self> {
            unsafe {
                // Bind IMFDXGIDeviceManager BEFORE media-type negotiation when MFT advertises MF_SA_D3D11_AWARE.
                let mut d3d11_bound = false;
                let mut d3d_manager: Option<IMFDXGIDeviceManager> = None;
                if is_hw {
                    if let Some(ctx) = dxgi_ctx {
                        let d3d_aware = mft
                            .GetAttributes()
                            .ok()
                            .and_then(|a| a.GetUINT32(&MF_SA_D3D11_AWARE).ok())
                            .unwrap_or(0)
                            != 0;
                        if d3d_aware {
                            let mgr_ptr = ctx.manager.as_raw() as usize;
                            if mft
                                .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr_ptr)
                                .is_ok()
                            {
                                d3d11_bound = true;
                                d3d_manager = Some(ctx.manager.clone());
                                debug!("bound IMFDXGIDeviceManager to HW H.264 MFT (GPU zero-copy enabled)");
                            }
                        }
                    }
                }

                let codec_api = mft.cast::<ICodecAPI>().ok();

                // Configure real-time low-latency zero-B-frame properties via ICodecAPI before type negotiation.
                if let Some(ref api) = codec_api {
                    let v_low_lat = VARIANT::from(true);
                    let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &v_low_lat);
                    let v_cbr = VARIANT::from(eAVEncCommonRateControlMode_CBR.0 as u32);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonRateControlMode, &v_cbr);
                    let v_br = VARIANT::from(bitrate_bps);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v_br);
                    let v_gop = VARIANT::from((fps.max(1) * 2).max(15));
                    let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &v_gop);
                    let v_bframes = VARIANT::from(0u32);
                    let _ = api.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &v_bframes);
                }

                let out_type = MFCreateMediaType()?;
                out_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                out_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
                out_type.SetUINT32(&MF_MT_AVG_BITRATE, bitrate_bps)?;
                out_type.SetUINT32(&MF_MT_INTERLACE_MODE, MF_VIDEO_INTERLACE_PROGRESSIVE)?;
                out_type.SetUINT64(&MF_MT_FRAME_SIZE, pack_u64(width, height))?;
                out_type.SetUINT64(&MF_MT_FRAME_RATE, pack_u64(fps.max(1), 1))?;
                out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, H264_PROFILE_BASELINE)?;
                if d3d11_bound {
                    let _ = out_type.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709.0 as u32);
                    let _ = out_type.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32);
                    let _ = out_type.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);
                }
                mft.SetOutputType(0, &out_type, 0)?;

                let in_type = MFCreateMediaType()?;
                in_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                in_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)?;
                in_type.SetUINT32(&MF_MT_INTERLACE_MODE, MF_VIDEO_INTERLACE_PROGRESSIVE)?;
                in_type.SetUINT64(&MF_MT_FRAME_SIZE, pack_u64(width, height))?;
                in_type.SetUINT64(&MF_MT_FRAME_RATE, pack_u64(fps.max(1), 1))?;
                if d3d11_bound {
                    let _ = in_type.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709.0 as u32);
                    let _ = in_type.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32);
                    let _ = in_type.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);
                }
                mft.SetInputType(0, &in_type, 0)?;

                if let Ok(attrs) = mft.GetAttributes() {
                    let _ = attrs.SetUINT32(&CODECAPI_AVLowLatencyMode, 1);
                }
                if let Some(ref api) = codec_api {
                    let v_low_lat = VARIANT::from(true);
                    let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &v_low_lat);
                    let v_br = VARIANT::from(bitrate_bps);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v_br);
                    let v_gop = VARIANT::from((fps.max(1) * 2).max(15));
                    let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &v_gop);
                    let v_bframes = VARIANT::from(0u32);
                    let _ = api.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &v_bframes);
                }

                mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
                mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;

                let is_async = mft
                    .GetAttributes()
                    .ok()
                    .and_then(|a| a.GetUINT32(&MF_TRANSFORM_ASYNC).ok())
                    .unwrap_or(0)
                    != 0;
                let event_gen = if is_async {
                    mft.cast::<IMFMediaEventGenerator>().ok()
                } else {
                    None
                };

                Ok(Self {
                    mft,
                    codec_api,
                    event_gen,
                    _d3d_manager: d3d_manager,
                    d3d11_bound,
                    input_tokens: 0,
                    width,
                    height,
                    fps: fps.max(1),
                    frame_idx: 0,
                    nv12_buf: if d3d11_bound {
                        Vec::new()
                    } else {
                        Vec::with_capacity((width as usize) * (height as usize) * 3 / 2)
                    },
                    is_hw,
                })
            }
        }

        pub fn width(&self) -> u32 {
            self.width
        }

        pub fn height(&self) -> u32 {
            self.height
        }

        pub fn is_d3d11_zero_copy(&self) -> bool {
            self.d3d11_bound
        }

        pub fn name(&self) -> &'static str {
            if self.d3d11_bound {
                "Windows MF H.264 (GPU Zero-Copy)"
            } else if self.is_hw {
                "Windows MediaFoundation H.264 (HW)"
            } else {
                "Windows MediaFoundation H.264 (SW)"
            }
        }

        pub fn set_bitrate(&mut self, bitrate_bps: u32) {
            if let Some(ref api) = self.codec_api {
                unsafe {
                    let v_br = VARIANT::from(bitrate_bps);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v_br);
                }
            }
        }

        pub fn encode_rgba(
            &mut self,
            rgba: &[u8],
            force_keyframe: bool,
        ) -> Result<Vec<EncodedVideoPacket>> {
            rgba_to_nv12(
                rgba,
                self.width as usize,
                self.height as usize,
                &mut self.nv12_buf,
            );
            self.encode_current_nv12(force_keyframe)
        }

        pub fn encode_bgra(
            &mut self,
            bgra: &[u8],
            force_keyframe: bool,
        ) -> Result<Vec<EncodedVideoPacket>> {
            bgra_to_nv12(
                bgra,
                self.width as usize,
                self.height as usize,
                &mut self.nv12_buf,
            );
            self.encode_current_nv12(force_keyframe)
        }

        /// Feeds a GPU-resident D3D11 NV12 texture directly to the HW H.264 MFT using
        /// `MFCreateDXGISurfaceBuffer` — zero PCIe readback and zero CPU pixel copy.
        pub fn encode_d3d11_nv12(
            &mut self,
            texture: &ID3D11Texture2D,
            force_keyframe: bool,
        ) -> Result<Vec<EncodedVideoPacket>> {
            unsafe {
                let sample = MFCreateSample()?;
                let buffer: IMFMediaBuffer =
                    MFCreateDXGISurfaceBuffer(&ID3D11Texture2D::IID, texture, 0, false)?;
                if let Ok(buf2d) = buffer.cast::<IMF2DBuffer>() {
                    if let Ok(len) = buf2d.GetContiguousLength() {
                        let _ = buffer.SetCurrentLength(len);
                    }
                }
                sample.AddBuffer(&buffer)?;
                self.submit_sample(sample, force_keyframe)
            }
        }

        fn encode_current_nv12(&mut self, force_keyframe: bool) -> Result<Vec<EncodedVideoPacket>> {
            unsafe {
                let sample = MFCreateSample()?;
                let buffer = MFCreateMemoryBuffer(self.nv12_buf.len() as u32)?;
                let mut ptr: *mut u8 = std::ptr::null_mut();
                buffer.Lock(&mut ptr, None, None)?;
                std::ptr::copy_nonoverlapping(self.nv12_buf.as_ptr(), ptr, self.nv12_buf.len());
                buffer.Unlock()?;
                buffer.SetCurrentLength(self.nv12_buf.len() as u32)?;
                sample.AddBuffer(&buffer)?;
                self.submit_sample(sample, force_keyframe)
            }
        }

        unsafe fn submit_sample(
            &mut self,
            sample: IMFSample,
            force_keyframe: bool,
        ) -> Result<Vec<EncodedVideoPacket>> {
            // Request IDR cleanly via ICodecAPI (NEVER use MFT_MESSAGE_COMMAND_FLUSH on async HW MFTs,
            // which invalidates METransformNeedInput tokens and causes MF_E_NOTACCEPTING!).
            if force_keyframe && self.frame_idx > 0 {
                if let Some(ref api) = self.codec_api {
                    let v_idr = VARIANT::from(1u32);
                    let _ = api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &v_idr);
                }
            }

            let dur_100ns = 10_000_000i64 / (self.fps.max(1) as i64);
            sample.SetSampleTime(self.frame_idx as i64 * dur_100ns)?;
            sample.SetSampleDuration(dur_100ns)?;
            self.frame_idx += 1;

            let mut out_packets = Vec::with_capacity(2);
                if let Some(ev_gen) = self.event_gen.clone() {
                    // 1. Wait until we hold at least one METransformNeedInput token
                    while self.input_tokens == 0 {
                        let ev = ev_gen.GetEvent(MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0))?;
                        let ev_type = ev.GetType()?;
                        if ev_type == METransformNeedInput.0 as u32 {
                            self.input_tokens += 1;
                        } else if ev_type == METransformHaveOutput.0 as u32 {
                            if let Some(pkt) = self.drain_output()? {
                                out_packets.push(pkt);
                            }
                        }
                    }
                    // 2. Feed this frame using one token
                    self.mft.ProcessInput(0, &sample, 0)?;
                    self.input_tokens -= 1;

                    // 3. Drain all ready outputs and additional NeedInput tokens without dropping any frames
                    for _ in 0..16 {
                        match ev_gen.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                            Ok(ev) => {
                                let ev_type = ev.GetType()?;
                                if ev_type == METransformNeedInput.0 as u32 {
                                    self.input_tokens += 1;
                                } else if ev_type == METransformHaveOutput.0 as u32 {
                                    if let Some(pkt) = self.drain_output()? {
                                        out_packets.push(pkt);
                                    }
                                }
                            }
                            Err(err) if err.code() == MF_E_NO_EVENTS_AVAILABLE => break,
                            Err(err) => return Err(err.into()),
                        }
                    }
                } else {
                    self.mft.ProcessInput(0, &sample, 0)?;
                    for _ in 0..4 {
                        match self.drain_output()? {
                            Some(pkt) => out_packets.push(pkt),
                            None => break,
                        }
                    }
                }
            Ok(out_packets)
        }

        unsafe fn drain_output(&mut self) -> Result<Option<EncodedVideoPacket>> {
            let stream_info: MFT_OUTPUT_STREAM_INFO = self.mft.GetOutputStreamInfo(0)?;
            let provides_samples =
                (stream_info.dwFlags & 0x100) != 0 || (stream_info.dwFlags & 0x200) != 0;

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
            // Take ownership out of ManuallyDrop so COM Release() runs on drop (prevents per-frame COM leak!).
            let sample_opt = std::mem::ManuallyDrop::take(&mut out_buf[0].pSample);
            let _events_opt = std::mem::ManuallyDrop::take(&mut out_buf[0].pEvents);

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
        is_bt709: bool,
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
                    let _ = attrs.SetUINT32(&CODECAPI_AVLowLatencyMode, 1);
                }
                if let Ok(api) = mft.cast::<ICodecAPI>() {
                    let v_low = VARIANT::from(true);
                    let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &v_low);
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
                is_bt709: true,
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
            // Take ownership out of ManuallyDrop so COM Release() runs on drop (prevents ~4MB/frame leak!).
            let sample_opt = std::mem::ManuallyDrop::take(&mut out_buf[0].pSample);
            let _events_opt = std::mem::ManuallyDrop::take(&mut out_buf[0].pEvents);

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
            let nv12_slice = std::slice::from_raw_parts(ptr, cur_len as usize);

            let coded_h = self.coded_height as usize;
            let disp_w = self.display_width as usize;
            let disp_h = self.display_height as usize;
            let stride = (self.stride as usize).max(self.coded_width as usize);
            let uv_offset = stride * coded_h;
            let rgba = if nv12_slice.len() >= uv_offset + stride * (disp_h / 2) {
                nv12_to_rgba_inner(nv12_slice, disp_w, disp_h, stride, uv_offset, self.is_bt709)
            } else {
                nv12_to_rgba(nv12_slice, disp_w, disp_h, stride)
            };
            buf.Unlock().map_err(|e| DecodeOutputErr::Other(e.into()))?;

            Ok(Some(DecodedVideoFrame {
                width: self.display_width,
                height: self.display_height,
                rgba,
            }))
        }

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
            if let Ok(matrix) = mt.GetUINT32(&MF_MT_YUV_MATRIX) {
                self.is_bt709 = matrix == MFVideoTransferMatrix_BT709.0 as u32;
            }
        }
    }

    enum DecodeOutputErr {
        StreamChanged,
        Other(anyhow::Error),
    }
    use DecodeOutputErr::{Other, StreamChanged};
}
