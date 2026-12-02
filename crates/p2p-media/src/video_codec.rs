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

/// Pixel format of a decoded frame ready for direct GPU texture upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedPixelFormat {
    /// Tightly packed 8-bit RGBA (`width * height * 4` bytes).
    Rgba,
    /// Tightly packed planar NV12: Y plane (`y_stride * height`) followed at `uv_offset`
    /// by interleaved UV plane (`y_stride * (height / 2)`). Uploaded directly as R8 + RG8
    /// textures for GPU Fragment Shader YUV->RGB conversion (62.5% less PCIe bandwidth).
    Nv12 {
        y_stride: u32,
        uv_offset: usize,
        is_bt709: bool,
    },
}

/// Decoded video frame backed by a recyclable `Vec<u8>` buffer for zero-allocation ping-pong rendering.
#[derive(Debug, Clone)]
pub struct DecodedGpuFrame {
    pub width: u32,
    pub height: u32,
    pub format: DecodedPixelFormat,
    pub data: Vec<u8>,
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

/// Decodes JPEG directly into a caller-supplied reusable RGBA buffer (zero steady-state allocation).
pub fn decode_jpeg_into_rgba(data: &[u8], out_rgba: &mut Vec<u8>) -> Result<(u32, u32)> {
    let mut decoder = zune_jpeg::JpegDecoder::new(data);
    let opts = zune_jpeg::zune_core::options::DecoderOptions::default()
        .jpeg_set_out_colorspace(zune_jpeg::zune_core::colorspace::ColorSpace::RGBA);
    decoder.set_options(opts);
    decoder
        .decode_headers()
        .map_err(|e| anyhow!("jpeg header decode failed: {e:?}"))?;
    let info = decoder
        .info()
        .ok_or_else(|| anyhow!("jpeg decoder missing frame dimensions"))?;
    let expected = decoder
        .output_buffer_size()
        .ok_or_else(|| anyhow!("jpeg decoder missing output buffer size"))?;
    out_rgba.resize(expected, 0);
    decoder
        .decode_into(out_rgba)
        .map_err(|e| anyhow!("jpeg decode failed: {e:?}"))?;
    Ok((info.width as u32, info.height as u32))
}

pub fn decode_jpeg_to_rgba(data: &[u8]) -> Result<DecodedVideoFrame> {
    let mut rgba = Vec::new();
    let (width, height) = decode_jpeg_into_rgba(data, &mut rgba)?;
    Ok(DecodedVideoFrame {
        width,
        height,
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

/// High-level decoder dispatching H.264 (Windows MF DXVA/D3D11 HW -> SW) / JPEG / RawRgba.
/// Supports zero-allocation native NV12 decoding via `decode_into` for direct GPU shader rendering.
pub struct AutoVideoDecoder {
    #[cfg(target_os = "windows")]
    mf_h264: Option<win_mf::MfH264Decoder>,
    last_codec: Option<VideoCodec>,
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
            last_codec: None,
        }
    }

    pub fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "windows")]
        if let Some(ref dec) = self.mf_h264 {
            return dec.name();
        }
        match self.last_codec {
            Some(VideoCodec::Jpeg) => "JPEG (zune-jpeg)",
            Some(VideoCodec::RawRgba) => "Raw RGBA",
            _ => "Auto",
        }
    }

    /// Decodes a compressed video frame directly into a reusable caller-supplied buffer.
    /// H.264 outputs tightly-packed native NV12 (zero CPU YUV->RGB conversion, 62.5% smaller GPU upload).
    pub fn decode_into(
        &mut self,
        codec: VideoCodec,
        payload: &[u8],
        out_buf: &mut Vec<u8>,
    ) -> Result<Option<(u32, u32, DecodedPixelFormat)>> {
        self.last_codec = Some(codec);
        match codec {
            VideoCodec::Jpeg => {
                let (w, h) = decode_jpeg_into_rgba(payload, out_buf)?;
                Ok(Some((w, h, DecodedPixelFormat::Rgba)))
            }
            VideoCodec::H264 => {
                #[cfg(target_os = "windows")]
                {
                    if self.mf_h264.is_none() {
                        let dec = win_mf::MfH264Decoder::new()?;
                        info!(backend = dec.name(), "initialized Media Foundation H.264 decoder");
                        self.mf_h264 = Some(dec);
                    }
                    let res = self.mf_h264.as_mut().unwrap().decode_nv12_into(payload, out_buf);
                    match res {
                        Ok(v) => Ok(v),
                        Err(err) if self.mf_h264.as_ref().is_some_and(|d| d.is_dxva_hw()) => {
                            warn!(%err, "DXVA/D3D11 H.264 decode failed; falling back to software MF H.264 decoder");
                            let sw = win_mf::MfH264Decoder::new_software()?;
                            self.mf_h264 = Some(sw);
                            self.mf_h264.as_mut().unwrap().decode_nv12_into(payload, out_buf)
                        }
                        Err(err) => Err(err),
                    }
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let _ = (payload, out_buf);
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
                out_buf.clear();
                out_buf.extend_from_slice(&payload[8..]);
                Ok(Some((w, h, DecodedPixelFormat::Rgba)))
            }
            other => bail!("unsupported video codec: {other:?}"),
        }
    }

    /// Convenience RGBA decoder (converts NV12 -> RGBA on CPU for callers/tests expecting RGBA).
    pub fn decode(
        &mut self,
        codec: VideoCodec,
        payload: &[u8],
    ) -> Result<Option<DecodedVideoFrame>> {
        let mut buf = Vec::new();
        let Some((width, height, fmt)) = self.decode_into(codec, payload, &mut buf)? else {
            return Ok(None);
        };
        let rgba = match fmt {
            DecodedPixelFormat::Rgba => buf,
            DecodedPixelFormat::Nv12 {
                y_stride,
                uv_offset,
                is_bt709,
            } => nv12_to_rgba_inner(
                &buf,
                width as usize,
                height as usize,
                y_stride as usize,
                uv_offset,
                is_bt709,
            ),
        };
        Ok(Some(DecodedVideoFrame {
            width,
            height,
            rgba,
        }))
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
        bgra_to_nv12, rgba_to_nv12, DecodedPixelFormat, EncodedVideoPacket,
    };
    use crate::capture::DxgiDeviceContext;
    use anyhow::{anyhow, Result};
    use bytes::Bytes;
    use p2p_proto::app::VideoCodec;
    use std::sync::Once;
    use tracing::debug;
    use windows::core::{Interface, GUID, VARIANT};
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Texture2D,
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
        D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
        D3D11_USAGE_STAGING,
    };
    use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC};
    use windows::Win32::Media::MediaFoundation::{
        eAVEncCommonRateControlMode_CBR, ICodecAPI, IMF2DBuffer, IMFActivate, IMFDXGIBuffer,
        IMFDXGIDeviceManager, IMFMediaBuffer, IMFMediaEventGenerator, IMFSample, IMFTransform,
        MFCreateDXGIDeviceManager, MFCreateDXGISurfaceBuffer, MFCreateMediaType,
        MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video, MFNominalRange_16_235, MFStartup,
        MFTEnumEx, MFVideoArea, MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoPrimaries_BT709,
        MFVideoTransferMatrix_BT709, METransformHaveOutput, METransformNeedInput,
        MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS, MFSTARTUP_NOSOCKET, MF_E_NOTACCEPTING,
        MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE,
        MF_E_TRANSFORM_TYPE_NOT_SET, MF_EVENT_FLAG_NO_WAIT, MF_MT_AVG_BITRATE,
        MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
        MF_MT_MAJOR_TYPE, MF_MT_MINIMUM_DISPLAY_APERTURE, MF_MT_MPEG2_PROFILE, MF_MT_SUBTYPE,
        MF_MT_VIDEO_NOMINAL_RANGE, MF_MT_VIDEO_PRIMARIES, MF_MT_YUV_MATRIX, MF_SA_D3D11_AWARE,
        MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION, MFT_CATEGORY_VIDEO_DECODER,
        MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE,
        MFT_ENUM_FLAG_LOCALMFT, MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT,
        MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
        MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES,
        MFT_OUTPUT_STREAM_INFO, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MFT_REGISTER_TYPE_INFO,
        CODECAPI_AVDecVideoAcceleration_H264, CODECAPI_AVEncCommonMeanBitRate,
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

    struct DxvaDecodeContext {
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        manager: IMFDXGIDeviceManager,
        staging_nv12: Option<(ID3D11Texture2D, u32, u32)>,
    }

    impl DxvaDecodeContext {
        fn create() -> Result<Self> {
            unsafe {
                let mut device = None;
                let mut context = None;
                D3D11CreateDevice(
                    None,
                    D3D_DRIVER_TYPE_HARDWARE,
                    None,
                    D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    None,
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut context),
                )?;
                let device = device.ok_or_else(|| anyhow!("D3D11CreateDevice returned no device"))?;
                let context =
                    context.ok_or_else(|| anyhow!("D3D11CreateDevice returned no context"))?;
                if let Ok(mt) = device.cast::<ID3D11Multithread>() {
                    let _ = mt.SetMultithreadProtected(true);
                }
                let mut reset_token = 0u32;
                let mut mgr_opt: Option<IMFDXGIDeviceManager> = None;
                MFCreateDXGIDeviceManager(&mut reset_token, &mut mgr_opt)?;
                let manager =
                    mgr_opt.ok_or_else(|| anyhow!("MFCreateDXGIDeviceManager returned None"))?;
                manager.ResetDevice(&device, reset_token)?;
                Ok(Self {
                    device,
                    context,
                    manager,
                    staging_nv12: None,
                })
            }
        }

        unsafe fn ensure_staging_nv12(&mut self, w: u32, h: u32) -> Result<&ID3D11Texture2D> {
            let needs_create = match &self.staging_nv12 {
                Some((_, sw, sh)) => *sw != w || *sh != h,
                None => true,
            };
            if needs_create {
                let desc = D3D11_TEXTURE2D_DESC {
                    Width: w,
                    Height: h,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: DXGI_FORMAT_NV12,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_STAGING,
                    BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    MiscFlags: 0,
                };
                let mut tex: Option<ID3D11Texture2D> = None;
                self.device.CreateTexture2D(&desc, None, Some(&mut tex))?;
                let tex = tex.ok_or_else(|| anyhow!("CreateTexture2D NV12 staging returned None"))?;
                self.staging_nv12 = Some((tex, w, h));
            }
            Ok(&self.staging_nv12.as_ref().unwrap().0)
        }
    }

    /// Copies a strided NV12 surface (Y plane + UV plane at `src_pitch * src_plane_h`) into a
    /// tightly packed NV12 buffer (`disp_w * disp_h + disp_w * (disp_h / 2)`) with zero zero-fill
    /// overhead and fast single-memcpy path when `src_pitch == disp_w`.
    #[inline]
    unsafe fn copy_nv12_packed(
        src_base: *const u8,
        src_pitch: usize,
        src_plane_h: usize,
        disp_w: usize,
        disp_h: usize,
        out_buf: &mut Vec<u8>,
    ) {
        let uv_h = disp_h / 2;
        let y_len = disp_w * disp_h;
        let uv_len = disp_w * uv_h;
        let total = y_len + uv_len;
        out_buf.clear();
        out_buf.reserve(total);
        // SAFETY: Every single byte in 0..total is written by the Y and UV copies below.
        out_buf.set_len(total);

        let dst_y = out_buf.as_mut_ptr();
        let dst_uv = dst_y.add(y_len);
        let src_uv = src_base.add(src_pitch * src_plane_h);

        if src_pitch == disp_w {
            std::ptr::copy_nonoverlapping(src_base, dst_y, y_len);
            std::ptr::copy_nonoverlapping(src_uv, dst_uv, uv_len);
        } else {
            for y in 0..disp_h {
                std::ptr::copy_nonoverlapping(
                    src_base.add(y * src_pitch),
                    dst_y.add(y * disp_w),
                    disp_w,
                );
            }
            for y in 0..uv_h {
                std::ptr::copy_nonoverlapping(
                    src_uv.add(y * src_pitch),
                    dst_uv.add(y * disp_w),
                    disp_w,
                );
            }
        }
    }

    pub struct MfH264Decoder {
        mft: IMFTransform,
        dxva: Option<DxvaDecodeContext>,
        dxva_active: bool,
        coded_width: u32,
        coded_height: u32,
        display_width: u32,
        display_height: u32,
        stride: u32,
        is_bt709: bool,
        output_stream_info: Option<MFT_OUTPUT_STREAM_INFO>,
        frame_idx: u64,
    }

    impl MfH264Decoder {
        pub fn new() -> Result<Self> {
            Self::init_internal(true)
        }

        pub fn new_software() -> Result<Self> {
            Self::init_internal(false)
        }

        fn init_internal(enable_dxva: bool) -> Result<Self> {
            let (mft, _is_hw) = activate_sync_mft(
                MFT_CATEGORY_VIDEO_DECODER,
                MFVideoFormat_H264,
                MFVideoFormat_NV12,
            )?;

            let mut dxva = if enable_dxva {
                DxvaDecodeContext::create().ok()
            } else {
                None
            };
            let mut dxva_active = false;

            unsafe {
                if let Ok(attrs) = mft.GetAttributes() {
                    let _ = attrs.SetUINT32(&CODECAPI_AVLowLatencyMode, 1);
                    if enable_dxva {
                        let _ = attrs.SetUINT32(&CODECAPI_AVDecVideoAcceleration_H264, 1);
                    }
                    let d3d11_aware = attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) != 0;
                    if d3d11_aware {
                        if let Some(ref ctx) = dxva {
                            if mft
                                .ProcessMessage(
                                    MFT_MESSAGE_SET_D3D_MANAGER,
                                    ctx.manager.as_raw() as usize,
                                )
                                .is_ok()
                            {
                                dxva_active = true;
                                debug!("MF H.264 decoder bound to IMFDXGIDeviceManager (DXVA/D3D11 HW active)");
                            }
                        }
                    }
                }
                if !dxva_active {
                    dxva = None;
                }

                if let Ok(api) = mft.cast::<ICodecAPI>() {
                    let v_low = VARIANT::from(true);
                    let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &v_low);
                }

                let in_type = MFCreateMediaType()?;
                in_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                in_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
                mft.SetInputType(0, &in_type, 0)?;

                let out_type = MFCreateMediaType()?;
                out_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                out_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)?;
                let _ = mft.SetOutputType(0, &out_type, 0);

                mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
                mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
            }

            let mut dec = Self {
                mft,
                dxva,
                dxva_active,
                coded_width: 1280,
                coded_height: 720,
                display_width: 1280,
                display_height: 720,
                stride: 1280,
                is_bt709: true,
                output_stream_info: None,
                frame_idx: 0,
            };
            unsafe {
                if let Ok(mt) = dec.mft.GetOutputCurrentType(0) {
                    dec.update_dimensions_from_mt(&mt);
                }
                if let Ok(si) = dec.mft.GetOutputStreamInfo(0) {
                    dec.output_stream_info = Some(si);
                }
            }
            Ok(dec)
        }

        pub fn is_dxva_hw(&self) -> bool {
            self.dxva_active
        }

        pub fn name(&self) -> &'static str {
            if self.dxva_active {
                "Windows MF H.264 (DXVA/D3D11 HW)"
            } else {
                "Windows MF H.264 (SW)"
            }
        }

        /// Feeds one Annex-B H.264 access unit and drains ALL ready output frames (keeping the
        /// freshest decoded frame in `out_buf` as tightly packed NV12 so decode queues never lag).
        pub fn decode_nv12_into(
            &mut self,
            annex_b: &[u8],
            out_buf: &mut Vec<u8>,
        ) -> Result<Option<(u32, u32, DecodedPixelFormat)>> {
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

                let mut got_frame = false;
                if let Err(err) = self.mft.ProcessInput(0, &sample, 0) {
                    if err.code() == MF_E_NOTACCEPTING {
                        // Output buffer full: drain ready outputs first, then retry ProcessInput once.
                        if self.drain_all_outputs(out_buf)? {
                            got_frame = true;
                        }
                        self.mft.ProcessInput(0, &sample, 0)?;
                    } else {
                        return Err(err.into());
                    }
                }

                if self.drain_all_outputs(out_buf)? {
                    got_frame = true;
                }

                if got_frame {
                    let w = self.display_width;
                    let h = self.display_height;
                    Ok(Some((
                        w,
                        h,
                        DecodedPixelFormat::Nv12 {
                            y_stride: w,
                            uv_offset: (w as usize) * (h as usize),
                            is_bt709: self.is_bt709,
                        },
                    )))
                } else {
                    Ok(None)
                }
            }
        }

        /// Drains every ready output frame from the MFT until `MF_E_TRANSFORM_NEED_MORE_INPUT`.
        /// Overwrites `out_buf` with the freshest frame so multi-frame bursts introduce zero lag.
        unsafe fn drain_all_outputs(&mut self, out_buf: &mut Vec<u8>) -> Result<bool> {
            let mut produced = false;
            for _ in 0..16 {
                match self.try_read_output_nv12(out_buf) {
                    Ok(true) => {
                        produced = true;
                    }
                    Ok(false) => break,
                    Err(StreamChanged) => {
                        self.reconfigure_output_type()?;
                    }
                    Err(Other(e)) => return Err(e),
                }
            }
            Ok(produced)
        }

        unsafe fn reconfigure_output_type(&mut self) -> Result<()> {
            for idx in 0..16 {
                let Ok(mt) = self.mft.GetOutputAvailableType(0, idx) else {
                    break;
                };
                if mt.GetGUID(&MF_MT_SUBTYPE).ok() == Some(MFVideoFormat_NV12) {
                    self.mft.SetOutputType(0, &mt, 0)?;
                    self.update_dimensions_from_mt(&mt);
                    self.output_stream_info = self.mft.GetOutputStreamInfo(0).ok();
                    return Ok(());
                }
            }
            Err(anyhow!("H.264 decoder did not offer NV12 output type"))
        }

        unsafe fn try_read_output_nv12(
            &mut self,
            out_buf: &mut Vec<u8>,
        ) -> std::result::Result<bool, DecodeOutputErr> {
            let stream_info = match self.output_stream_info {
                Some(si) => si,
                None => match self.mft.GetOutputStreamInfo(0) {
                    Ok(si) => {
                        self.output_stream_info = Some(si);
                        si
                    }
                    Err(e) if e.code() == MF_E_TRANSFORM_TYPE_NOT_SET => {
                        return Err(DecodeOutputErr::StreamChanged);
                    }
                    Err(e) => return Err(DecodeOutputErr::Other(e.into())),
                },
            };

            let provides_samples = (stream_info.dwFlags
                & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32
                    | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0 as u32))
                != 0;
            let out_sample = if provides_samples {
                None
            } else {
                let s = MFCreateSample().map_err(|e| DecodeOutputErr::Other(e.into()))?;
                let sz = stream_info
                    .cbSize
                    .max((self.coded_width * self.coded_height * 3 / 2).max(1920 * 1088 * 2));
                let b = MFCreateMemoryBuffer(sz).map_err(|e| DecodeOutputErr::Other(e.into()))?;
                s.AddBuffer(&b)
                    .map_err(|e| DecodeOutputErr::Other(e.into()))?;
                Some(s)
            };

            let mut out_data = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: std::mem::ManuallyDrop::new(out_sample),
                dwStatus: 0,
                pEvents: std::mem::ManuallyDrop::new(None),
            }];
            let mut status = 0u32;

            let hr = self.mft.ProcessOutput(0, &mut out_data, &mut status);
            // Take ownership out of ManuallyDrop so COM Release() runs on drop (prevents ~4MB/frame leak!).
            let sample_opt = std::mem::ManuallyDrop::take(&mut out_data[0].pSample);
            let _events_opt = std::mem::ManuallyDrop::take(&mut out_data[0].pEvents);

            if let Err(err) = hr {
                if err.code() == MF_E_TRANSFORM_STREAM_CHANGE
                    || err.code() == MF_E_TRANSFORM_TYPE_NOT_SET
                {
                    self.output_stream_info = None;
                    return Err(DecodeOutputErr::StreamChanged);
                }
                if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT {
                    return Ok(false);
                }
                return Err(DecodeOutputErr::Other(anyhow!(
                    "MF H.264 decode ProcessOutput failed: {err}"
                )));
            }

            let Some(sample) = sample_opt else {
                return Ok(false);
            };

            let disp_w = (self.display_width & !1).max(2) as usize;
            let disp_h = (self.display_height & !1).max(2) as usize;

            // Fast path 1: DXVA/D3D11 hardware decoded NV12 texture array slice -> cached staging NV12 copy
            if let Some(ref mut dxva) = self.dxva {
                if let Ok(buf0) = sample.GetBufferByIndex(0) {
                    if let Ok(dxgi_buf) = buf0.cast::<IMFDXGIBuffer>() {
                        let mut raw_tex: *mut std::ffi::c_void = std::ptr::null_mut();
                        if dxgi_buf
                            .GetResource(&ID3D11Texture2D::IID, &mut raw_tex)
                            .is_ok()
                            && !raw_tex.is_null()
                        {
                            let src_tex = ID3D11Texture2D::from_raw(raw_tex);
                            let subresource = dxgi_buf.GetSubresourceIndex().unwrap_or(0);
                            let mut desc = D3D11_TEXTURE2D_DESC::default();
                            src_tex.GetDesc(&mut desc);
                            let staging = dxva
                                .ensure_staging_nv12(desc.Width, desc.Height)
                                .map_err(DecodeOutputErr::Other)?
                                .clone();
                            dxva.context.CopySubresourceRegion(
                                &staging,
                                0,
                                0,
                                0,
                                0,
                                &src_tex,
                                subresource,
                                None,
                            );
                            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                            dxva.context
                                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                                .map_err(|e| DecodeOutputErr::Other(e.into()))?;
                            let copy_w = disp_w.min(desc.Width as usize);
                            let copy_h = disp_h.min(desc.Height as usize);
                            copy_nv12_packed(
                                mapped.pData as *const u8,
                                mapped.RowPitch as usize,
                                desc.Height as usize,
                                copy_w,
                                copy_h,
                                out_buf,
                            );
                            dxva.context.Unmap(&staging, 0);
                            return Ok(true);
                        }
                    }
                }
            }

            // Fast path 2: IMF2DBuffer::Lock2D (software decoder or linear DXGI surface without extra copy)
            if let Ok(buf0) = sample.GetBufferByIndex(0) {
                if let Ok(buf2d) = buf0.cast::<IMF2DBuffer>() {
                    let mut scan0: *mut u8 = std::ptr::null_mut();
                    let mut pitch: i32 = 0;
                    if buf2d.Lock2D(&mut scan0, &mut pitch).is_ok() && !scan0.is_null() && pitch > 0
                    {
                        let coded_h = (self.coded_height as usize).max(disp_h);
                        copy_nv12_packed(
                            scan0 as *const u8,
                            pitch as usize,
                            coded_h,
                            disp_w,
                            disp_h,
                            out_buf,
                        );
                        let _ = buf2d.Unlock2D();
                        return Ok(true);
                    }
                }
            }

            // Fallback path 3: Contiguous linear IMFMediaBuffer
            let buf: IMFMediaBuffer = sample
                .ConvertToContiguousBuffer()
                .map_err(|e| DecodeOutputErr::Other(e.into()))?;
            let mut ptr: *mut u8 = std::ptr::null_mut();
            let mut cur_len: u32 = 0;
            buf.Lock(&mut ptr, None, Some(&mut cur_len))
                .map_err(|e| DecodeOutputErr::Other(e.into()))?;
            let total_len = cur_len as usize;
            let stride = (self.stride as usize).max(self.coded_width as usize).max(disp_w);
            let coded_h = (self.coded_height as usize).max(disp_h);
            let plane_h = if total_len >= stride * coded_h + stride * (disp_h / 2) {
                coded_h
            } else {
                disp_h
            };
            if total_len >= stride * plane_h + stride * (disp_h / 2) {
                copy_nv12_packed(ptr as *const u8, stride, plane_h, disp_w, disp_h, out_buf);
                buf.Unlock().map_err(|e| DecodeOutputErr::Other(e.into()))?;
                Ok(true)
            } else {
                buf.Unlock().map_err(|e| DecodeOutputErr::Other(e.into()))?;
                Ok(false)
            }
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
