use anyhow::Result;

/// RAII guard that requests 1 ms OS timer resolution on Windows (`timeBeginPeriod(1)`)
/// so high-FPS capture/audio pacing sleeps accurately instead of coarse 15.6 ms ticks.
pub struct HighResTimerGuard {
    #[cfg(target_os = "windows")]
    active: bool,
}

impl HighResTimerGuard {
    pub fn new() -> Self {
        #[cfg(target_os = "windows")]
        {
            let ok = unsafe { windows::Win32::Media::timeBeginPeriod(1) == 0 };
            Self { active: ok }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self {}
        }
    }
}

impl Default for HighResTimerGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        if self.active {
            unsafe {
                let _ = windows::Win32::Media::timeEndPeriod(1);
            }
        }
    }
}

/// Decoded hardware pointer bitmap (RGBA8888) captured from DXGI `GetFramePointerShape`.
#[derive(Debug, Clone)]
pub struct CursorShapeData {
    pub shape_id: u32,
    pub width: u16,
    pub height: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub rgba: Vec<u8>,
}

/// Hardware pointer position, visibility, and optional new shape captured on each DXGI tick.
#[derive(Debug, Clone)]
pub struct CursorUpdate {
    pub visible: bool,
    pub x_norm: u16,
    pub y_norm: u16,
    pub shape_id: u32,
    pub shape: Option<CursorShapeData>,
}

/// Shared D3D11 + Media Foundation DXGI Device Manager handle (Windows GPU zero-copy path).
#[derive(Clone)]
pub struct DxgiDeviceContext {
    #[cfg(target_os = "windows")]
    pub(crate) _device: windows::Win32::Graphics::Direct3D11::ID3D11Device,
    #[cfg(target_os = "windows")]
    pub(crate) manager: windows::Win32::Media::MediaFoundation::IMFDXGIDeviceManager,
    #[cfg(target_os = "windows")]
    pub(crate) _reset_token: u32,
}

// SAFETY: `ID3D11Device` has `ID3D11Multithread::SetMultithreadProtected(true)` enabled and
// `IMFDXGIDeviceManager` is explicitly designed for multi-threaded sharing in Media Foundation.
unsafe impl Send for DxgiDeviceContext {}
unsafe impl Sync for DxgiDeviceContext {}

/// GPU-resident BT.709 NV12 frame produced by `ID3D11VideoProcessor` in a 3-slot VRAM ring pool.
/// Fed directly to Media Foundation HW H.264 MFT via `MFCreateDXGISurfaceBuffer` (zero PCIe readback).
#[derive(Clone)]
pub struct GpuNv12Frame {
    #[cfg(target_os = "windows")]
    pub(crate) texture: windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
    pub width: u32,
    pub height: u32,
}

unsafe impl Send for GpuNv12Frame {}

/// Output frame variant from a single capture step.
pub enum CapturedStepFrame {
    /// Zero-copy GPU-resident BT.709 NV12 texture ready for `IMFDXGIDeviceManager` HW H.264 MFT.
    GpuNv12(GpuNv12Frame),
    /// Scaled BGRA8888 bytes already written into the caller's reusable buffer (from GPU-scaled
    /// double-buffered staging ring or cached GDI DIB).
    CpuBgra { width: u32, height: u32 },
}

/// Combined result of one capture tick: optional desktop frame + independent hardware cursor update.
pub struct CaptureStep {
    pub frame: Option<CapturedStepFrame>,
    pub cursor: Option<CursorUpdate>,
}

/// Computes aspect-preserving even dimensions <= `max_width` x `max_height` (H.264 NV12 requires even sizes).
#[inline]
pub fn compute_scaled_even_dims(
    src_w: u32,
    src_h: u32,
    max_width: u32,
    max_height: u32,
) -> (u32, u32) {
    let max_w = max_width.max(16);
    let max_h = max_height.max(16);
    if src_w <= max_w && src_h <= max_h && src_w % 2 == 0 && src_h % 2 == 0 {
        return (src_w, src_h);
    }
    let scale_w = max_w as f32 / src_w.max(1) as f32;
    let scale_h = max_h as f32 / src_h.max(1) as f32;
    let scale = scale_w.min(scale_h).min(1.0);

    let dst_w = (((src_w as f32 * scale).round() as u32) & !1).max(16);
    let dst_h = (((src_h as f32 * scale).round() as u32) & !1).max(16);
    (dst_w, dst_h)
}

/// Copies (or bilinear downscales) a strided BGRA8888 surface into a tightly-packed
/// BGRA8888 destination buffer in a single pass with zero intermediate full-res allocations.
pub(crate) unsafe fn copy_or_downscale_bgra(
    src_base: *const u8,
    src_w: usize,
    src_h: usize,
    src_pitch: usize,
    dst_w: usize,
    dst_h: usize,
    out_bgra: &mut Vec<u8>,
) {
    let dst_len = dst_w * dst_h * 4;
    out_bgra.resize(dst_len, 0);

    if src_w == dst_w && src_h == dst_h {
        let row_bytes = dst_w * 4;
        if src_pitch == row_bytes {
            std::ptr::copy_nonoverlapping(src_base, out_bgra.as_mut_ptr(), dst_len);
        } else {
            for y in 0..dst_h {
                std::ptr::copy_nonoverlapping(
                    src_base.add(y * src_pitch),
                    out_bgra.as_mut_ptr().add(y * row_bytes),
                    row_bytes,
                );
            }
        }
        return;
    }

    // Fast 16.16 fixed-point bilinear downscale.
    let x_step = ((src_w as u64) << 16) / (dst_w as u64);
    let y_step = ((src_h as u64) << 16) / (dst_h as u64);
    let max_sx = src_w.saturating_sub(1);
    let max_sy = src_h.saturating_sub(1);

    for dy in 0..dst_h {
        let sy_fp = dy as u64 * y_step;
        let sy0 = (sy_fp >> 16) as usize;
        let sy1 = (sy0 + 1).min(max_sy);
        let wy = ((sy_fp & 0xFFFF) >> 8) as u32;
        let inv_wy = 256 - wy;

        let row0 = std::slice::from_raw_parts(src_base.add(sy0 * src_pitch), src_w * 4);
        let row1 = std::slice::from_raw_parts(src_base.add(sy1 * src_pitch), src_w * 4);
        let dst_row = &mut out_bgra[dy * dst_w * 4..(dy + 1) * dst_w * 4];

        let mut sx_fp = 0u64;
        for px in dst_row.chunks_exact_mut(4) {
            let sx0 = (sx_fp >> 16) as usize;
            let sx1 = (sx0 + 1).min(max_sx);
            let wx = ((sx_fp & 0xFFFF) >> 8) as u32;
            let inv_wx = 256 - wx;
            sx_fp += x_step;

            let i0 = sx0 * 4;
            let i1 = sx1 * 4;

            let w00 = inv_wx * inv_wy;
            let w01 = wx * inv_wy;
            let w10 = inv_wx * wy;
            let w11 = wx * wy;

            px[0] = ((row0[i0] as u32 * w00
                + row0[i1] as u32 * w01
                + row1[i0] as u32 * w10
                + row1[i1] as u32 * w11
                + 32768)
                >> 16) as u8;
            px[1] = ((row0[i0 + 1] as u32 * w00
                + row0[i1 + 1] as u32 * w01
                + row1[i0 + 1] as u32 * w10
                + row1[i1 + 1] as u32 * w11
                + 32768)
                >> 16) as u8;
            px[2] = ((row0[i0 + 2] as u32 * w00
                + row0[i1 + 2] as u32 * w01
                + row1[i0 + 2] as u32 * w10
                + row1[i1 + 2] as u32 * w11
                + 32768)
                >> 16) as u8;
            px[3] = 255;
        }
    }
}

/// Captured desktop frame in tightly-packed RGBA8888 format.
#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl CapturedFrame {
    /// Downscales frame proportionally if it exceeds `max_width` x `max_height`.
    /// Dimensions are rounded to even integers (required by H.264 NV12 encoders).
    pub fn downscale_if_needed(self, max_width: u32, max_height: u32) -> Self {
        let (dst_w, dst_h) =
            compute_scaled_even_dims(self.width, self.height, max_width, max_height);
        if dst_w == self.width && dst_h == self.height {
            return self;
        }

        let src_w = self.width as usize;
        let src_h = self.height as usize;
        let dw = dst_w as usize;
        let dh = dst_h as usize;
        let mut out = Vec::with_capacity(dw * dh * 4);
        unsafe {
            copy_or_downscale_bgra(
                self.rgba.as_ptr(),
                src_w,
                src_h,
                src_w * 4,
                dw,
                dh,
                &mut out,
            );
        }

        Self {
            width: dst_w,
            height: dst_h,
            rgba: out,
        }
    }
}

/// Cross-platform desktop screen capturer.
/// On Windows: prefers DXGI Desktop Duplication + D3D11 VideoProcessor (GPU zero-copy NV12 &
/// GPU-scaled double-buffered staging fallback + hardware pointer + dirty-rect optimization)
/// with cached Win32 GDI BitBlt fallback.
pub struct ScreenCapturer {
    #[cfg(target_os = "windows")]
    inner: win_impl::WindowsCapturer,
    #[cfg(not(target_os = "windows"))]
    frame_counter: u64,
}

impl ScreenCapturer {
    pub fn new(display_index: u32) -> Result<Self> {
        #[cfg(target_os = "windows")]
        {
            Ok(Self {
                inner: win_impl::WindowsCapturer::new(display_index)?,
            })
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = display_index;
            Ok(Self { frame_counter: 0 })
        }
    }

    pub fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "windows")]
        {
            self.inner.backend_name()
        }
        #[cfg(not(target_os = "windows"))]
        {
            "synthetic-fallback"
        }
    }

    /// Returns the shared D3D11 + `IMFDXGIDeviceManager` handle for zero-copy GPU H.264 encoding.
    pub fn dxgi_device_context(&self) -> Option<DxgiDeviceContext> {
        #[cfg(target_os = "windows")]
        {
            self.inner.dxgi_device_context()
        }
        #[cfg(not(target_os = "windows"))]
        {
            None
        }
    }

    /// Captures the current desktop frame in RGBA8888 format.
    pub fn capture_frame(&mut self) -> Result<Option<CapturedFrame>> {
        #[cfg(target_os = "windows")]
        {
            self.inner.capture_frame()
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.frame_counter += 1;
            let w = 1280u32;
            let h = 720u32;
            let mut rgba = vec![0u8; (w * h * 4) as usize];
            let shift = ((self.frame_counter * 4) % 256) as u8;
            for y in 0..h {
                for x in 0..w {
                    let i = ((y * w + x) * 4) as usize;
                    rgba[i] = ((x * 255 / w) as u8).wrapping_add(shift);
                    rgba[i + 1] = (y * 255 / h) as u8;
                    rgba[i + 2] = 96;
                    rgba[i + 3] = 255;
                }
            }
            Ok(Some(CapturedFrame {
                width: w,
                height: h,
                rgba,
            }))
        }
    }

    /// Captures scaled BGRA8888 directly into `out_bgra` (GPU-scaled + double-buffered staging on Windows).
    pub fn capture_frame_bgra_scaled(
        &mut self,
        max_width: u32,
        max_height: u32,
        out_bgra: &mut Vec<u8>,
    ) -> Result<Option<(u32, u32)>> {
        let step = self.capture_step(max_width, max_height, false, out_bgra)?;
        match step.frame {
            Some(CapturedStepFrame::CpuBgra { width, height }) => Ok(Some((width, height))),
            _ => Ok(None),
        }
    }

    /// Unified high-performance capture tick:
    /// - When `prefer_gpu_nv12` is true and DXGI + `ID3D11VideoProcessor` is active, produces
    ///   `CapturedStepFrame::GpuNv12` directly in VRAM (zero PCIe readback, zero CPU pixel loop).
    /// - Otherwise produces `CapturedStepFrame::CpuBgra` via GPU-scaled double-buffered staging or cached GDI.
    /// - Always returns `CursorUpdate` independently when hardware pointer position/shape changes,
    ///   even when desktop pixels are static (`frame: None`).
    pub fn capture_step(
        &mut self,
        max_width: u32,
        max_height: u32,
        prefer_gpu_nv12: bool,
        out_bgra: &mut Vec<u8>,
    ) -> Result<CaptureStep> {
        #[cfg(target_os = "windows")]
        {
            self.inner
                .capture_step(max_width, max_height, prefer_gpu_nv12, out_bgra)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = prefer_gpu_nv12;
            self.frame_counter += 1;
            let (w, h) = compute_scaled_even_dims(1280, 720, max_width, max_height);
            out_bgra.resize((w * h * 4) as usize, 255);
            let shift = ((self.frame_counter * 4) % 256) as u8;
            for y in 0..h {
                let row_off = (y * w * 4) as usize;
                let g = (y * 255 / h) as u8;
                for x in 0..w {
                    let i = row_off + (x * 4) as usize;
                    out_bgra[i] = 96;
                    out_bgra[i + 1] = g;
                    out_bgra[i + 2] = ((x * 255 / w) as u8).wrapping_add(shift);
                    out_bgra[i + 3] = 255;
                }
            }
            Ok(CaptureStep {
                frame: Some(CapturedStepFrame::CpuBgra {
                    width: w,
                    height: h,
                }),
                cursor: None,
            })
        }
    }
}

#[cfg(target_os = "windows")]
mod win_impl {
    use super::{
        compute_scaled_even_dims, copy_or_downscale_bgra, CaptureStep, CapturedFrame,
        CapturedStepFrame, CursorShapeData, CursorUpdate, DxgiDeviceContext, GpuNv12Frame,
    };
    use anyhow::{anyhow, Result};
    use std::ffi::c_void;
    use std::mem::ManuallyDrop;
    use tracing::{debug, info, warn};
    use windows::core::Interface;
    use windows::Win32::Foundation::{BOOL, RECT};
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Texture2D,
        ID3D11VideoContext, ID3D11VideoDevice, ID3D11VideoProcessor,
        ID3D11VideoProcessorEnumerator, ID3D11VideoProcessorInputView,
        ID3D11VideoProcessorOutputView, D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE,
        D3D11_BOX, D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ,
        D3D11_SDK_VERSION, D3D11_TEX2D_VPIV, D3D11_TEX2D_VPOV, D3D11_TEXTURE2D_DESC,
        D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
        D3D11_VIDEO_PROCESSOR_COLOR_SPACE, D3D11_VIDEO_PROCESSOR_CONTENT_DESC,
        D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0,
        D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0,
        D3D11_VIDEO_PROCESSOR_STREAM, D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
        D3D11_VPIV_DIMENSION_TEXTURE2D, D3D11_VPOV_DIMENSION_TEXTURE2D,
    };
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12, DXGI_RATIONAL, DXGI_SAMPLE_DESC,
    };
    use windows::Win32::Graphics::Dxgi::{
        IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, DXGI_ERROR_ACCESS_LOST,
        DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_MOVE_RECT,
        DXGI_OUTDUPL_POINTER_SHAPE_INFO, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR,
        DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME,
    };
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC,
        SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, HBITMAP,
        HDC, HGDIOBJ, SRCCOPY,
    };
    use windows::Win32::Media::MediaFoundation::{
        IMFDXGIDeviceManager, MFCreateDXGIDeviceManager, MFStartup, MFSTARTUP_NOSOCKET, MF_VERSION,
    };
    use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
        SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    };

    const NV12_RING_SIZE: usize = 3;

    struct Nv12RingSlot {
        texture: ID3D11Texture2D,
        vpov: ID3D11VideoProcessorOutputView,
    }

    /// GPU-resident D3D11 VideoProcessor pipeline performing hardware scaling and:
    /// - BGRA -> BT.709 NV12 into a 3-slot VRAM ring pool (zero-copy HW H.264), AND
    /// - BGRA -> scaled BGRA into a double-buffered staging ring (non-stalling SW/JPEG fallback).
    struct GpuVideoPipeline {
        video_device: ID3D11VideoDevice,
        video_context: ID3D11VideoContext,
        src_w: u32,
        src_h: u32,
        dst_w: u32,
        dst_h: u32,
        /// Full-res VRAM copy updated via dirty rects (guarantees VPIV compatibility across all GPUs).
        gpu_desktop: ID3D11Texture2D,
        gpu_desktop_vpiv: ID3D11VideoProcessorInputView,
        gpu_desktop_primed: bool,
        enumerator: ID3D11VideoProcessorEnumerator,
        vp_nv12: Option<ID3D11VideoProcessor>,
        nv12_ring: Vec<Nv12RingSlot>,
        nv12_ring_idx: usize,
        vp_bgra: Option<ID3D11VideoProcessor>,
        bgra_rt: Option<(ID3D11Texture2D, ID3D11VideoProcessorOutputView)>,
        /// Double-buffered scaled staging textures to eliminate GPU/CPU Map() pipeline stalls.
        staging_ring: [Option<ID3D11Texture2D>; 2],
        staging_write_idx: usize,
        staging_primed: bool,
        frame_seq: u32,
    }

    impl GpuVideoPipeline {
        fn new(
            device: &ID3D11Device,
            context: &ID3D11DeviceContext,
            src_w: u32,
            src_h: u32,
            dst_w: u32,
            dst_h: u32,
        ) -> Result<Self> {
            unsafe {
                let video_device: ID3D11VideoDevice = device.cast()?;
                let video_context: ID3D11VideoContext = context.cast()?;

                let content_desc = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                    InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                    InputFrameRate: DXGI_RATIONAL {
                        Numerator: 60,
                        Denominator: 1,
                    },
                    InputWidth: src_w,
                    InputHeight: src_h,
                    OutputFrameRate: DXGI_RATIONAL {
                        Numerator: 60,
                        Denominator: 1,
                    },
                    OutputWidth: dst_w,
                    OutputHeight: dst_h,
                    Usage: D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
                };
                let enumerator = video_device.CreateVideoProcessorEnumerator(&content_desc)?;

                let gpu_desktop = create_default_tex(
                    device,
                    src_w,
                    src_h,
                    DXGI_FORMAT_B8G8R8A8_UNORM,
                    (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
                )?;
                let vpiv_desc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                    FourCC: 0,
                    ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                    Anonymous: D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                        Texture2D: D3D11_TEX2D_VPIV {
                            MipSlice: 0,
                            ArraySlice: 0,
                        },
                    },
                };
                let mut vpiv = None;
                video_device.CreateVideoProcessorInputView(
                    &gpu_desktop,
                    &enumerator,
                    &vpiv_desc,
                    Some(&mut vpiv),
                )?;
                let gpu_desktop_vpiv =
                    vpiv.ok_or_else(|| anyhow!("CreateVideoProcessorInputView returned None"))?;

                // Build BT.709 NV12 processor + 3-slot VRAM ring pool
                let (vp_nv12, nv12_ring) = match Self::init_nv12_ring(
                    device,
                    &video_device,
                    &video_context,
                    &enumerator,
                    src_w,
                    src_h,
                    dst_w,
                    dst_h,
                ) {
                    Ok((vp, ring)) => (Some(vp), ring),
                    Err(err) => {
                        debug!(%err, "D3D11 VideoProcessor NV12 ring unavailable on this GPU");
                        (None, Vec::new())
                    }
                };

                // Build GPU-scaled BGRA processor + double-buffered staging ring for SW/JPEG fallback
                let (vp_bgra, bgra_rt, staging_ring) = match Self::init_bgra_scaler(
                    device,
                    &video_device,
                    &video_context,
                    &enumerator,
                    src_w,
                    src_h,
                    dst_w,
                    dst_h,
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        debug!(%err, "D3D11 VideoProcessor BGRA scaler unavailable on this GPU");
                        (None, None, [None, None])
                    }
                };

                Ok(Self {
                    video_device,
                    video_context,
                    src_w,
                    src_h,
                    dst_w,
                    dst_h,
                    gpu_desktop,
                    gpu_desktop_vpiv,
                    gpu_desktop_primed: false,
                    enumerator,
                    vp_nv12,
                    nv12_ring,
                    nv12_ring_idx: 0,
                    vp_bgra,
                    bgra_rt,
                    staging_ring,
                    staging_write_idx: 0,
                    staging_primed: false,
                    frame_seq: 0,
                })
            }
        }

        #[allow(clippy::too_many_arguments)]
        unsafe fn init_nv12_ring(
            device: &ID3D11Device,
            video_device: &ID3D11VideoDevice,
            video_context: &ID3D11VideoContext,
            enumerator: &ID3D11VideoProcessorEnumerator,
            src_w: u32,
            src_h: u32,
            dst_w: u32,
            dst_h: u32,
        ) -> Result<(ID3D11VideoProcessor, Vec<Nv12RingSlot>)> {
            let vp = video_device.CreateVideoProcessor(enumerator, 0)?;

            // Input: Full-range RGB (0..255); Output: BT.709 limited-range YCbCr (16..235)
            let in_cs = D3D11_VIDEO_PROCESSOR_COLOR_SPACE { _bitfield: 2 << 4 };
            let out_cs = D3D11_VIDEO_PROCESSOR_COLOR_SPACE {
                _bitfield: (1 << 2) | (1 << 4),
            };
            video_context.VideoProcessorSetStreamColorSpace(&vp, 0, &in_cs);
            video_context.VideoProcessorSetOutputColorSpace(&vp, &out_cs);

            let src_rect = RECT {
                left: 0,
                top: 0,
                right: src_w as i32,
                bottom: src_h as i32,
            };
            let dst_rect = RECT {
                left: 0,
                top: 0,
                right: dst_w as i32,
                bottom: dst_h as i32,
            };
            video_context.VideoProcessorSetStreamSourceRect(&vp, 0, true, Some(&src_rect));
            video_context.VideoProcessorSetStreamDestRect(&vp, 0, true, Some(&dst_rect));

            let vpov_desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 },
                },
            };

            let mut ring = Vec::with_capacity(NV12_RING_SIZE);
            for _ in 0..NV12_RING_SIZE {
                let tex = create_default_tex(
                    device,
                    dst_w,
                    dst_h,
                    DXGI_FORMAT_NV12,
                    (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
                )?;
                let mut vpov = None;
                video_device.CreateVideoProcessorOutputView(
                    &tex,
                    enumerator,
                    &vpov_desc,
                    Some(&mut vpov),
                )?;
                let vpov =
                    vpov.ok_or_else(|| anyhow!("CreateVideoProcessorOutputView(NV12) returned None"))?;
                ring.push(Nv12RingSlot { texture: tex, vpov });
            }

            Ok((vp, ring))
        }

        #[allow(clippy::too_many_arguments)]
        unsafe fn init_bgra_scaler(
            device: &ID3D11Device,
            video_device: &ID3D11VideoDevice,
            video_context: &ID3D11VideoContext,
            enumerator: &ID3D11VideoProcessorEnumerator,
            src_w: u32,
            src_h: u32,
            dst_w: u32,
            dst_h: u32,
        ) -> Result<(
            Option<ID3D11VideoProcessor>,
            Option<(ID3D11Texture2D, ID3D11VideoProcessorOutputView)>,
            [Option<ID3D11Texture2D>; 2],
        )> {
            let vp = video_device.CreateVideoProcessor(enumerator, 0)?;
            let rgb_full = D3D11_VIDEO_PROCESSOR_COLOR_SPACE { _bitfield: 2 << 4 };
            video_context.VideoProcessorSetStreamColorSpace(&vp, 0, &rgb_full);
            video_context.VideoProcessorSetOutputColorSpace(&vp, &rgb_full);

            let src_rect = RECT {
                left: 0,
                top: 0,
                right: src_w as i32,
                bottom: src_h as i32,
            };
            let dst_rect = RECT {
                left: 0,
                top: 0,
                right: dst_w as i32,
                bottom: dst_h as i32,
            };
            video_context.VideoProcessorSetStreamSourceRect(&vp, 0, true, Some(&src_rect));
            video_context.VideoProcessorSetStreamDestRect(&vp, 0, true, Some(&dst_rect));

            let rt = create_default_tex(
                device,
                dst_w,
                dst_h,
                DXGI_FORMAT_B8G8R8A8_UNORM,
                (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
            )?;
            let vpov_desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 },
                },
            };
            let mut vpov = None;
            video_device.CreateVideoProcessorOutputView(
                &rt,
                enumerator,
                &vpov_desc,
                Some(&mut vpov),
            )?;
            let vpov =
                vpov.ok_or_else(|| anyhow!("CreateVideoProcessorOutputView(BGRA) returned None"))?;

            let st0 = create_staging_tex(device, dst_w, dst_h)?;
            let st1 = create_staging_tex(device, dst_w, dst_h)?;
            Ok((Some(vp), Some((rt, vpov)), [Some(st0), Some(st1)]))
        }

        fn matches(&self, src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> bool {
            self.src_w == src_w && self.src_h == src_h && self.dst_w == dst_w && self.dst_h == dst_h
        }

        /// Copies only dirty rectangles (when available & no move rects) from DXGI desktop texture
        /// into `gpu_desktop` in VRAM.
        unsafe fn update_gpu_desktop(
            &mut self,
            context: &ID3D11DeviceContext,
            src_tex: &ID3D11Texture2D,
            dirty_rects: &[RECT],
            has_move_rects: bool,
        ) {
            if !self.gpu_desktop_primed || has_move_rects || dirty_rects.is_empty() {
                context.CopyResource(&self.gpu_desktop, src_tex);
                self.gpu_desktop_primed = true;
                return;
            }
            for r in dirty_rects {
                let left = (r.left.max(0) as u32).min(self.src_w);
                let top = (r.top.max(0) as u32).min(self.src_h);
                let right = (r.right.max(0) as u32).min(self.src_w);
                let bottom = (r.bottom.max(0) as u32).min(self.src_h);
                if right <= left || bottom <= top {
                    continue;
                }
                let src_box = D3D11_BOX {
                    left,
                    top,
                    front: 0,
                    right,
                    bottom,
                    back: 1,
                };
                context.CopySubresourceRegion(
                    &self.gpu_desktop,
                    0,
                    left,
                    top,
                    0,
                    src_tex,
                    0,
                    Some(&src_box),
                );
            }
        }

        unsafe fn blt_to_nv12(&mut self) -> Result<Option<GpuNv12Frame>> {
            let Some(ref vp) = self.vp_nv12 else {
                return Ok(None);
            };
            if self.nv12_ring.is_empty() {
                return Ok(None);
            }
            let slot_idx = self.nv12_ring_idx;
            self.nv12_ring_idx = (self.nv12_ring_idx + 1) % self.nv12_ring.len();
            let slot = &self.nv12_ring[slot_idx];

            let mut streams = [D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: BOOL(1),
                OutputIndex: 0,
                InputFrameOrField: 0,
                PastFrames: 0,
                FutureFrames: 0,
                ppPastSurfaces: std::ptr::null_mut(),
                pInputSurface: ManuallyDrop::new(Some(self.gpu_desktop_vpiv.clone())),
                ppFutureSurfaces: std::ptr::null_mut(),
                ppPastSurfacesRight: std::ptr::null_mut(),
                pInputSurfaceRight: ManuallyDrop::new(None),
                ppFutureSurfacesRight: std::ptr::null_mut(),
            }];
            let res = self
                .video_context
                .VideoProcessorBlt(vp, &slot.vpov, self.frame_seq, &streams);
            // Release ManuallyDrop COM reference immediately (prevents COM refcount leak).
            let _ = ManuallyDrop::take(&mut streams[0].pInputSurface);
            let _ = ManuallyDrop::take(&mut streams[0].pInputSurfaceRight);
            res?;
            self.frame_seq = self.frame_seq.wrapping_add(1);

            Ok(Some(GpuNv12Frame {
                texture: slot.texture.clone(),
                width: self.dst_w,
                height: self.dst_h,
            }))
        }

        /// GPU-scales `gpu_desktop` to `dst_w x dst_h` BGRA, queues CopyResource into double-buffered
        /// staging slot `write_idx`, and reads back the completed previous slot `read_idx` (zero stall).
        unsafe fn blt_and_readback_bgra_double_buffered(
            &mut self,
            context: &ID3D11DeviceContext,
            out_bgra: &mut Vec<u8>,
        ) -> Result<Option<(u32, u32)>> {
            let (Some(ref vp), Some((ref rt, ref vpov))) = (&self.vp_bgra, &self.bgra_rt) else {
                return Ok(None);
            };
            let (Some(ref st0), Some(ref st1)) = (&self.staging_ring[0], &self.staging_ring[1])
            else {
                return Ok(None);
            };

            let mut streams = [D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: BOOL(1),
                OutputIndex: 0,
                InputFrameOrField: 0,
                PastFrames: 0,
                FutureFrames: 0,
                ppPastSurfaces: std::ptr::null_mut(),
                pInputSurface: ManuallyDrop::new(Some(self.gpu_desktop_vpiv.clone())),
                ppFutureSurfaces: std::ptr::null_mut(),
                ppPastSurfacesRight: std::ptr::null_mut(),
                pInputSurfaceRight: ManuallyDrop::new(None),
                ppFutureSurfacesRight: std::ptr::null_mut(),
            }];
            let res = self
                .video_context
                .VideoProcessorBlt(vp, vpov, self.frame_seq, &streams);
            let _ = ManuallyDrop::take(&mut streams[0].pInputSurface);
            let _ = ManuallyDrop::take(&mut streams[0].pInputSurfaceRight);
            res?;
            self.frame_seq = self.frame_seq.wrapping_add(1);

            let write_idx = self.staging_write_idx;
            let write_tex = if write_idx == 0 { st0 } else { st1 };
            context.CopyResource(write_tex, rt);

            // On first frame, read write_tex directly so client sees an image immediately;
            // on every subsequent frame, read the alternate slot whose DMA completed last tick!
            let read_tex = if self.staging_primed {
                if write_idx == 0 {
                    st1
                } else {
                    st0
                }
            } else {
                self.staging_primed = true;
                write_tex
            };
            self.staging_write_idx = 1 - write_idx;

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            context.Map(read_tex, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            copy_or_downscale_bgra(
                mapped.pData as *const u8,
                self.dst_w as usize,
                self.dst_h as usize,
                mapped.RowPitch as usize,
                self.dst_w as usize,
                self.dst_h as usize,
                out_bgra,
            );
            context.Unmap(read_tex, 0);

            Ok(Some((self.dst_w, self.dst_h)))
        }

        #[allow(dead_code)]
        fn keep_alive(&self) -> (&ID3D11VideoDevice, &ID3D11VideoProcessorEnumerator) {
            (&self.video_device, &self.enumerator)
        }
    }

    unsafe fn create_default_tex(
        device: &ID3D11Device,
        width: u32,
        height: u32,
        format: DXGI_FORMAT,
        bind_flags: u32,
    ) -> Result<ID3D11Texture2D> {
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: format,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: bind_flags,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut tex = None;
        device.CreateTexture2D(&desc, None, Some(&mut tex))?;
        tex.ok_or_else(|| anyhow!("CreateTexture2D(DEFAULT) returned None"))
    }

    unsafe fn create_staging_tex(
        device: &ID3D11Device,
        width: u32,
        height: u32,
    ) -> Result<ID3D11Texture2D> {
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut tex = None;
        device.CreateTexture2D(&desc, None, Some(&mut tex))?;
        tex.ok_or_else(|| anyhow!("CreateTexture2D(STAGING) returned None"))
    }

    /// Cached Win32 GDI compatible DC & top-down DIBSection (rebuilt ONLY on resolution change,
    /// eliminating tens of MB of per-frame virtual memory commits and page faults).
    struct GdiCache {
        mem_dc: HDC,
        hbm: HBITMAP,
        old_obj: HGDIOBJ,
        bits: *mut c_void,
        width: i32,
        height: i32,
    }

    impl Drop for GdiCache {
        fn drop(&mut self) {
            unsafe {
                if !self.mem_dc.is_invalid() {
                    if !self.old_obj.is_invalid() {
                        SelectObject(self.mem_dc, self.old_obj);
                    }
                    if !self.hbm.is_invalid() {
                        let _ = DeleteObject(self.hbm);
                    }
                    let _ = DeleteDC(self.mem_dc);
                }
            }
        }
    }

    struct DxgiState {
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        duplication: IDXGIOutputDuplication,
        dxgi_ctx: Option<DxgiDeviceContext>,
        display_w: u32,
        display_h: u32,
        gpu_pipeline: Option<GpuVideoPipeline>,
        /// Fallback full-res staging texture (used only if ID3D11VideoProcessor is unavailable).
        fallback_staging: Option<ID3D11Texture2D>,
        fallback_staging_w: u32,
        fallback_staging_h: u32,
        fallback_staging_primed: bool,
        /// Reusable DXGI metadata & pointer shape scratch buffers.
        dirty_rects: Vec<RECT>,
        move_rects: Vec<DXGI_OUTDUPL_MOVE_RECT>,
        pointer_buf: Vec<u8>,
        cursor_shape_id: u32,
    }

    pub struct WindowsCapturer {
        display_index: u32,
        dxgi: Option<DxgiState>,
        gdi_cache: Option<GdiCache>,
        has_captured_first: bool,
    }

    impl WindowsCapturer {
        pub fn new(display_index: u32) -> Result<Self> {
            let dxgi = match init_dxgi(display_index) {
                Ok(state) => {
                    info!(
                        display_index,
                        has_dxgi_mgr = state.dxgi_ctx.is_some(),
                        "Windows DXGI Desktop Duplication initialized"
                    );
                    Some(state)
                }
                Err(err) => {
                    warn!(%err, "DXGI Desktop Duplication unavailable; falling back to cached Win32 GDI BitBlt");
                    None
                }
            };
            Ok(Self {
                display_index,
                dxgi,
                gdi_cache: None,
                has_captured_first: false,
            })
        }

        pub fn backend_name(&self) -> &'static str {
            if let Some(ref d) = self.dxgi {
                if d.dxgi_ctx.is_some() {
                    return "Windows DXGI + D3D11VideoProcessor (GPU Zero-Copy)";
                }
                return "Windows DXGI Desktop Duplication";
            }
            "Windows GDI BitBlt (Cached DIB)"
        }

        pub fn dxgi_device_context(&self) -> Option<DxgiDeviceContext> {
            self.dxgi.as_ref().and_then(|d| d.dxgi_ctx.clone())
        }

        pub fn capture_frame(&mut self) -> Result<Option<CapturedFrame>> {
            let mut bgra = Vec::new();
            let step = self.capture_step(u32::MAX, u32::MAX, false, &mut bgra)?;
            let Some(CapturedStepFrame::CpuBgra { width, height }) = step.frame else {
                return Ok(None);
            };
            for px in bgra.chunks_exact_mut(4) {
                px.swap(0, 2);
                px[3] = 255;
            }
            Ok(Some(CapturedFrame {
                width,
                height,
                rgba: bgra,
            }))
        }

        pub fn capture_step(
            &mut self,
            max_width: u32,
            max_height: u32,
            prefer_gpu_nv12: bool,
            out_bgra: &mut Vec<u8>,
        ) -> Result<CaptureStep> {
            if self.dxgi.is_some() {
                match self.capture_dxgi_step(max_width, max_height, prefer_gpu_nv12, out_bgra) {
                    Ok(step) => {
                        if step.frame.is_some() {
                            self.has_captured_first = true;
                            return Ok(step);
                        }
                        if !self.has_captured_first {
                            if let Ok((w, h)) =
                                self.capture_gdi_cached_bgra(max_width, max_height, out_bgra)
                            {
                                self.has_captured_first = true;
                                return Ok(CaptureStep {
                                    frame: Some(CapturedStepFrame::CpuBgra {
                                        width: w,
                                        height: h,
                                    }),
                                    cursor: step.cursor,
                                });
                            }
                        }
                        return Ok(step);
                    }
                    Err(err) => {
                        warn!(%err, "DXGI capture error; reinitializing or falling back to cached GDI");
                        self.dxgi = init_dxgi(self.display_index).ok();
                    }
                }
            }

            let (w, h) = self.capture_gdi_cached_bgra(max_width, max_height, out_bgra)?;
            self.has_captured_first = true;
            Ok(CaptureStep {
                frame: Some(CapturedStepFrame::CpuBgra {
                    width: w,
                    height: h,
                }),
                cursor: None,
            })
        }

        fn capture_dxgi_step(
            &mut self,
            max_width: u32,
            max_height: u32,
            prefer_gpu_nv12: bool,
            out_bgra: &mut Vec<u8>,
        ) -> Result<CaptureStep> {
            let state = self.dxgi.as_mut().ok_or_else(|| anyhow!("no dxgi state"))?;
            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource = None;

            let hr = unsafe {
                state
                    .duplication
                    .AcquireNextFrame(16, &mut frame_info, &mut resource)
            };
            if let Err(err) = hr {
                if err.code() == DXGI_ERROR_WAIT_TIMEOUT {
                    return Ok(CaptureStep {
                        frame: None,
                        cursor: None,
                    });
                }
                if err.code() == DXGI_ERROR_ACCESS_LOST {
                    return Err(anyhow!("DXGI_ERROR_ACCESS_LOST"));
                }
                return Err(anyhow!("AcquireNextFrame failed: {err}"));
            }

            // Always capture hardware pointer position & shape (even on cursor-only ticks!).
            let cursor = extract_dxgi_cursor(state, &frame_info);

            // If no desktop pixel update occurred after first frame, return cursor immediately without encoding!
            let has_pixel_update = !self.has_captured_first
                || frame_info.LastPresentTime != 0
                || frame_info.AccumulatedFrames > 0;
            if !has_pixel_update {
                unsafe {
                    let _ = state.duplication.ReleaseFrame();
                }
                return Ok(CaptureStep {
                    frame: None,
                    cursor,
                });
            }

            // Query DXGI dirty rects & move rects to skip no-op presents & limit VRAM/staging copies.
            let mut has_move_rects = false;
            state.dirty_rects.clear();
            state.move_rects.clear();
            if frame_info.TotalMetadataBufferSize > 0 {
                unsafe {
                    let mut move_bytes_req = 0u32;
                    let move_cap_bytes =
                        (frame_info.TotalMetadataBufferSize as usize).max(std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>());
                    let move_elems = move_cap_bytes / std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>();
                    state.move_rects.resize(move_elems.max(1), DXGI_OUTDUPL_MOVE_RECT::default());
                    if state
                        .duplication
                        .GetFrameMoveRects(
                            (state.move_rects.len() * std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>())
                                as u32,
                            state.move_rects.as_mut_ptr(),
                            &mut move_bytes_req,
                        )
                        .is_ok()
                    {
                        let count =
                            (move_bytes_req as usize) / std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>();
                        state.move_rects.truncate(count);
                        has_move_rects = count > 0;
                    } else {
                        state.move_rects.clear();
                    }

                    let mut dirty_bytes_req = 0u32;
                    let dirty_elems =
                        (frame_info.TotalMetadataBufferSize as usize) / std::mem::size_of::<RECT>();
                    state.dirty_rects.resize(dirty_elems.max(1), RECT::default());
                    if state
                        .duplication
                        .GetFrameDirtyRects(
                            (state.dirty_rects.len() * std::mem::size_of::<RECT>()) as u32,
                            state.dirty_rects.as_mut_ptr(),
                            &mut dirty_bytes_req,
                        )
                        .is_ok()
                    {
                        let count = (dirty_bytes_req as usize) / std::mem::size_of::<RECT>();
                        state.dirty_rects.truncate(count);
                    } else {
                        state.dirty_rects.clear();
                    }
                }
                // Desktop reported metadata with 0 dirty rects and 0 move rects after first frame -> skip!
                if self.has_captured_first && !has_move_rects && state.dirty_rects.is_empty() {
                    unsafe {
                        let _ = state.duplication.ReleaseFrame();
                    }
                    return Ok(CaptureStep {
                        frame: None,
                        cursor,
                    });
                }
            }

            let frame_res: Result<Option<CapturedStepFrame>> = (|| {
                let res = resource.ok_or_else(|| anyhow!("missing desktop resource"))?;
                let tex: ID3D11Texture2D = res.cast()?;
                let mut desc = D3D11_TEXTURE2D_DESC::default();
                unsafe { tex.GetDesc(&mut desc) };
                state.display_w = desc.Width;
                state.display_h = desc.Height;

                let (dst_w, dst_h) = if max_width == u32::MAX && max_height == u32::MAX {
                    (desc.Width, desc.Height)
                } else {
                    compute_scaled_even_dims(desc.Width, desc.Height, max_width, max_height)
                };

                // Rebuild GPU VideoProcessor pipeline on first frame or resolution change.
                let need_vp_init = match &state.gpu_pipeline {
                    Some(vp) => !vp.matches(desc.Width, desc.Height, dst_w, dst_h),
                    None => true,
                };
                if need_vp_init {
                    state.gpu_pipeline = GpuVideoPipeline::new(
                        &state.device,
                        &state.context,
                        desc.Width,
                        desc.Height,
                        dst_w,
                        dst_h,
                    )
                    .ok();
                }

                // Fast Path 1 & 2: D3D11 VideoProcessor (GPU zero-copy NV12 OR GPU-scaled double-buffered BGRA)
                if let Some(ref mut vp) = state.gpu_pipeline {
                    unsafe {
                        vp.update_gpu_desktop(
                            &state.context,
                            &tex,
                            &state.dirty_rects,
                            has_move_rects,
                        );
                        if prefer_gpu_nv12 {
                            if let Ok(Some(nv12_frame)) = vp.blt_to_nv12() {
                                return Ok(Some(CapturedStepFrame::GpuNv12(nv12_frame)));
                            }
                        }
                        if let Ok(Some((w, h))) =
                            vp.blt_and_readback_bgra_double_buffered(&state.context, out_bgra)
                        {
                            return Ok(Some(CapturedStepFrame::CpuBgra {
                                width: w,
                                height: h,
                            }));
                        }
                    }
                }

                // Fallback Path 3: Dirty-rect partial copy into full-res staging texture + CPU bilinear downscale
                if state.fallback_staging.is_none()
                    || state.fallback_staging_w != desc.Width
                    || state.fallback_staging_h != desc.Height
                {
                    let st = unsafe { create_staging_tex(&state.device, desc.Width, desc.Height)? };
                    state.fallback_staging = Some(st);
                    state.fallback_staging_w = desc.Width;
                    state.fallback_staging_h = desc.Height;
                    state.fallback_staging_primed = false;
                }
                let staging = state.fallback_staging.as_ref().unwrap();
                unsafe {
                    if !state.fallback_staging_primed
                        || has_move_rects
                        || state.dirty_rects.is_empty()
                    {
                        state.context.CopyResource(staging, &tex);
                        state.fallback_staging_primed = true;
                    } else {
                        for r in &state.dirty_rects {
                            let left = (r.left.max(0) as u32).min(desc.Width);
                            let top = (r.top.max(0) as u32).min(desc.Height);
                            let right = (r.right.max(0) as u32).min(desc.Width);
                            let bottom = (r.bottom.max(0) as u32).min(desc.Height);
                            if right <= left || bottom <= top {
                                continue;
                            }
                            let src_box = D3D11_BOX {
                                left,
                                top,
                                front: 0,
                                right,
                                bottom,
                                back: 1,
                            };
                            state.context.CopySubresourceRegion(
                                staging,
                                0,
                                left,
                                top,
                                0,
                                &tex,
                                0,
                                Some(&src_box),
                            );
                        }
                    }

                    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                    state
                        .context
                        .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
                    copy_or_downscale_bgra(
                        mapped.pData as *const u8,
                        desc.Width as usize,
                        desc.Height as usize,
                        mapped.RowPitch as usize,
                        dst_w as usize,
                        dst_h as usize,
                        out_bgra,
                    );
                    state.context.Unmap(staging, 0);
                }

                Ok(Some(CapturedStepFrame::CpuBgra {
                    width: dst_w,
                    height: dst_h,
                }))
            })();

            unsafe {
                let _ = state.duplication.ReleaseFrame();
            }

            Ok(CaptureStep {
                frame: frame_res?,
                cursor,
            })
        }

        /// Cached Win32 GDI BitBlt capture: reuses `CreateCompatibleDC` + `CreateDIBSection` across
        /// frames and only recreates them if virtual desktop dimensions change.
        fn capture_gdi_cached_bgra(
            &mut self,
            max_width: u32,
            max_height: u32,
            out_bgra: &mut Vec<u8>,
        ) -> Result<(u32, u32)> {
            unsafe {
                let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
                let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
                let mut w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
                let mut h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
                if w <= 0 || h <= 0 {
                    w = GetSystemMetrics(SM_CXSCREEN);
                    h = GetSystemMetrics(SM_CYSCREEN);
                }
                if w <= 0 || h <= 0 {
                    return Err(anyhow!("invalid screen dimensions: {w}x{h}"));
                }

                let screen_dc = GetDC(None);
                if screen_dc.is_invalid() {
                    return Err(anyhow!("GetDC failed"));
                }

                let need_rebuild = match &self.gdi_cache {
                    Some(c) => c.width != w || c.height != h || c.bits.is_null(),
                    None => true,
                };
                if need_rebuild {
                    // Drop old cached DC/DIB cleanly first.
                    self.gdi_cache = None;
                    let mem_dc = CreateCompatibleDC(screen_dc);
                    if mem_dc.is_invalid() {
                        ReleaseDC(None, screen_dc);
                        return Err(anyhow!("CreateCompatibleDC failed"));
                    }
                    let bmi = BITMAPINFO {
                        bmiHeader: BITMAPINFOHEADER {
                            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                            biWidth: w,
                            biHeight: -h, // top-down 32-bit BGRA DIB
                            biPlanes: 1,
                            biBitCount: 32,
                            biCompression: BI_RGB.0,
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    let mut bits: *mut c_void = std::ptr::null_mut();
                    let hbm = match CreateDIBSection(
                        mem_dc,
                        &bmi,
                        DIB_RGB_COLORS,
                        &mut bits,
                        None,
                        0,
                    ) {
                        Ok(b) => b,
                        Err(err) => {
                            let _ = DeleteDC(mem_dc);
                            ReleaseDC(None, screen_dc);
                            return Err(err.into());
                        }
                    };
                    let old_obj = SelectObject(mem_dc, hbm);
                    self.gdi_cache = Some(GdiCache {
                        mem_dc,
                        hbm,
                        old_obj,
                        bits,
                        width: w,
                        height: h,
                    });
                }

                let cache = self.gdi_cache.as_ref().unwrap();
                let blt_res = BitBlt(
                    cache.mem_dc,
                    0,
                    0,
                    w,
                    h,
                    screen_dc,
                    x,
                    y,
                    SRCCOPY | CAPTUREBLT,
                );
                ReleaseDC(None, screen_dc);
                blt_res?;

                let (dst_w, dst_h) = if max_width == u32::MAX && max_height == u32::MAX {
                    (w as u32, h as u32)
                } else {
                    compute_scaled_even_dims(w as u32, h as u32, max_width, max_height)
                };

                copy_or_downscale_bgra(
                    cache.bits as *const u8,
                    w as usize,
                    h as usize,
                    (w as usize) * 4,
                    dst_w as usize,
                    dst_h as usize,
                    out_bgra,
                );
                Ok((dst_w, dst_h))
            }
        }
    }

    fn extract_dxgi_cursor(
        state: &mut DxgiState,
        frame_info: &DXGI_OUTDUPL_FRAME_INFO,
    ) -> Option<CursorUpdate> {
        if frame_info.LastMouseUpdateTime == 0 {
            return None;
        }
        let disp_w = state.display_w.max(1) as f32;
        let disp_h = state.display_h.max(1) as f32;
        let px = frame_info.PointerPosition.Position.x.max(0) as f32;
        let py = frame_info.PointerPosition.Position.y.max(0) as f32;
        let x_norm = ((px / disp_w).clamp(0.0, 1.0) * 65535.0).round() as u16;
        let y_norm = ((py / disp_h).clamp(0.0, 1.0) * 65535.0).round() as u16;
        let visible = frame_info.PointerPosition.Visible.as_bool();

        let mut new_shape = None;
        if frame_info.PointerShapeBufferSize > 0 {
            let req_len = frame_info.PointerShapeBufferSize as usize;
            if state.pointer_buf.len() < req_len {
                state.pointer_buf.resize(req_len, 0);
            }
            let mut shape_info = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();
            let mut actual_len = 0u32;
            let ok = unsafe {
                state.duplication.GetFramePointerShape(
                    state.pointer_buf.len() as u32,
                    state.pointer_buf.as_mut_ptr() as *mut c_void,
                    &mut actual_len,
                    &mut shape_info,
                )
            };
            if ok.is_ok() && actual_len > 0 && shape_info.Width > 0 && shape_info.Height > 0 {
                if let Some((w, h, rgba)) =
                    convert_dxgi_pointer_to_rgba(&shape_info, &state.pointer_buf[..actual_len as usize])
                {
                    // Cap cursor size at 64x64 for compact RLE control frame transmission
                    if w <= 64 && h <= 64 {
                        state.cursor_shape_id = state.cursor_shape_id.wrapping_add(1).max(1);
                        new_shape = Some(CursorShapeData {
                            shape_id: state.cursor_shape_id,
                            width: w as u16,
                            height: h as u16,
                            hotspot_x: (shape_info.HotSpot.x.max(0) as u16).min(w as u16),
                            hotspot_y: (shape_info.HotSpot.y.max(0) as u16).min(h as u16),
                            rgba,
                        });
                    }
                }
            }
        }

        Some(CursorUpdate {
            visible,
            x_norm,
            y_norm,
            shape_id: state.cursor_shape_id,
            shape: new_shape,
        })
    }

    fn convert_dxgi_pointer_to_rgba(
        info: &DXGI_OUTDUPL_POINTER_SHAPE_INFO,
        raw: &[u8],
    ) -> Option<(u32, u32, Vec<u8>)> {
        let w = info.Width;
        let pitch = info.Pitch as usize;
        if info.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0 as u32
            || info.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0 as u32
        {
            let h = info.Height;
            let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
            let is_masked = info.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0 as u32;
            for y in 0..(h as usize) {
                let row_off = y * pitch;
                if row_off + (w as usize) * 4 > raw.len() {
                    return None;
                }
                for x in 0..(w as usize) {
                    let si = row_off + x * 4;
                    let di = (y * (w as usize) + x) * 4;
                    let b = raw[si];
                    let g = raw[si + 1];
                    let r = raw[si + 2];
                    let a = raw[si + 3];
                    if is_masked {
                        // Masked color: alpha == 0 -> opaque color; alpha != 0 -> XOR/transparent fallback
                        if a == 0 {
                            rgba[di] = r;
                            rgba[di + 1] = g;
                            rgba[di + 2] = b;
                            rgba[di + 3] = 255;
                        } else if (r | g | b) != 0 {
                            // Approximate XOR cursor (e.g., I-beam) with high-contrast semi-opaque stroke
                            rgba[di] = 255 - r;
                            rgba[di + 1] = 255 - g;
                            rgba[di + 2] = 255 - b;
                            rgba[di + 3] = 220;
                        }
                    } else {
                        rgba[di] = r;
                        rgba[di + 1] = g;
                        rgba[di + 2] = b;
                        rgba[di + 3] = a;
                    }
                }
            }
            Some((w, h, rgba))
        } else if info.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0 as u32 {
            // Monochrome cursor has double height: top half = AND mask, bottom half = XOR mask.
            let h = info.Height / 2;
            if h == 0 {
                return None;
            }
            let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
            for y in 0..(h as usize) {
                let and_row = y * pitch;
                let xor_row = (y + h as usize) * pitch;
                if xor_row + pitch > raw.len() {
                    return None;
                }
                for x in 0..(w as usize) {
                    let byte_idx = x / 8;
                    let bit = 0x80u8 >> (x % 8);
                    let and_bit = (raw[and_row + byte_idx] & bit) != 0;
                    let xor_bit = (raw[xor_row + byte_idx] & bit) != 0;
                    let di = (y * (w as usize) + x) * 4;
                    match (and_bit, xor_bit) {
                        (false, false) => {
                            // Opaque black
                            rgba[di..di + 4].copy_from_slice(&[0, 0, 0, 255]);
                        }
                        (false, true) => {
                            // Opaque white
                            rgba[di..di + 4].copy_from_slice(&[255, 255, 255, 255]);
                        }
                        (true, false) => {
                            // Transparent
                        }
                        (true, true) => {
                            // Inverted (e.g. I-beam cursor) -> visible crisp white stroke with dark edge
                            rgba[di..di + 4].copy_from_slice(&[240, 240, 240, 230]);
                        }
                    }
                }
            }
            Some((w, h, rgba))
        } else {
            None
        }
    }

    fn init_dxgi(display_index: u32) -> Result<DxgiState> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let _ = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

            let mut device = None;
            let mut context = None;
            // Enable VIDEO_SUPPORT so ID3D11VideoDevice & IMFDXGIDeviceManager work on the exact same device.
            let create_res = D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                None,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            );
            if create_res.is_err() {
                D3D11CreateDevice(
                    None,
                    D3D_DRIVER_TYPE_HARDWARE,
                    None,
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    None,
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut context),
                )?;
            }
            let device = device.ok_or_else(|| anyhow!("D3D11CreateDevice returned no device"))?;
            let context = context.ok_or_else(|| anyhow!("D3D11CreateDevice returned no context"))?;

            // Enable D3D11 multithread protection so Capture + VideoProcessor + MF HW MFT safely share device.
            if let Ok(mt) = device.cast::<ID3D11Multithread>() {
                let _ = mt.SetMultithreadProtected(true);
            }

            // Create IMFDXGIDeviceManager bound to this exact D3D11 device for zero-copy HW H.264 MFT.
            let dxgi_ctx = (|| -> Result<DxgiDeviceContext> {
                let mut reset_token = 0u32;
                let mut mgr_opt: Option<IMFDXGIDeviceManager> = None;
                MFCreateDXGIDeviceManager(&mut reset_token, &mut mgr_opt)?;
                let manager = mgr_opt.ok_or_else(|| anyhow!("MFCreateDXGIDeviceManager returned None"))?;
                manager.ResetDevice(&device, reset_token)?;
                Ok(DxgiDeviceContext {
                    _device: device.clone(),
                    manager,
                    _reset_token: reset_token,
                })
            })()
            .ok();

            let dxgi_device: IDXGIDevice = device.cast()?;
            let adapter = dxgi_device.GetAdapter()?;
            let output = adapter.EnumOutputs(display_index)?;
            let (display_w, display_h) = match output.GetDesc() {
                Ok(out_desc) => (
                    (out_desc.DesktopCoordinates.right - out_desc.DesktopCoordinates.left).max(1)
                        as u32,
                    (out_desc.DesktopCoordinates.bottom - out_desc.DesktopCoordinates.top).max(1)
                        as u32,
                ),
                Err(_) => (1920, 1080),
            };

            let output1: IDXGIOutput1 = output.cast()?;
            let duplication = output1.DuplicateOutput(&device)?;

            Ok(DxgiState {
                device,
                context,
                duplication,
                dxgi_ctx,
                display_w,
                display_h,
                gpu_pipeline: None,
                fallback_staging: None,
                fallback_staging_w: 0,
                fallback_staging_h: 0,
                fallback_staging_primed: false,
                dirty_rects: Vec::with_capacity(32),
                move_rects: Vec::with_capacity(8),
                pointer_buf: Vec::with_capacity(16 * 1024),
                cursor_shape_id: 0,
            })
        }
    }
}
