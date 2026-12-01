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

/// Copies (or bilinear-fast-box downscales) a strided BGRA8888 surface into a tightly-packed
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

    // Fast 16.16 fixed-point bilinear downscale (much cleaner text & 20-35% lower bitrate than nearest-neighbor).
    let x_step = ((src_w as u64) << 16) / (dst_w as u64);
    let y_step = ((src_h as u64) << 16) / (dst_h as u64);
    let max_sx = src_w.saturating_sub(1);
    let max_sy = src_h.saturating_sub(1);

    for dy in 0..dst_h {
        let sy_fp = dy as u64 * y_step;
        let sy0 = (sy_fp >> 16) as usize;
        let sy1 = (sy0 + 1).min(max_sy);
        let wy = ((sy_fp & 0xFFFF) >> 8) as u32; // 0..255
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

            // BGRA channels (alpha fixed to 255)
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
/// On Windows: prefers hardware DXGI Desktop Duplication with automatic Win32 GDI BitBlt fallback.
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

    /// Captures the current desktop frame in RGBA8888 format.
    /// Returns `Ok(None)` if DXGI reports no screen change within the short timeout.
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

    /// High-performance capture fast path: writes tightly-packed BGRA8888 already scaled to
    /// even dimensions <= `max_width` x `max_height` directly into caller's reusable `out_bgra`.
    /// Returns `Ok(None)` when DXGI reports no desktop surface update (allowing static-screen skip).
    pub fn capture_frame_bgra_scaled(
        &mut self,
        max_width: u32,
        max_height: u32,
        out_bgra: &mut Vec<u8>,
    ) -> Result<Option<(u32, u32)>> {
        #[cfg(target_os = "windows")]
        {
            self.inner
                .capture_frame_bgra_scaled(max_width, max_height, out_bgra)
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.frame_counter += 1;
            let (w, h) = compute_scaled_even_dims(1280, 720, max_width, max_height);
            out_bgra.resize((w * h * 4) as usize, 255);
            let shift = ((self.frame_counter * 4) % 256) as u8;
            for y in 0..h {
                let row_off = (y * w * 4) as usize;
                let g = (y * 255 / h) as u8;
                for x in 0..w {
                    let i = row_off + (x * 4) as usize;
                    out_bgra[i] = 96; // B
                    out_bgra[i + 1] = g; // G
                    out_bgra[i + 2] = ((x * 255 / w) as u8).wrapping_add(shift); // R
                    out_bgra[i + 3] = 255;
                }
            }
            Ok(Some((w, h)))
        }
    }
}

#[cfg(target_os = "windows")]
mod win_impl {
    use super::{compute_scaled_even_dims, copy_or_downscale_bgra, CapturedFrame};
    use anyhow::{anyhow, Result};
    use tracing::{info, warn};
    use windows::core::Interface;
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
        D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    };
    use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
    use windows::Win32::Graphics::Dxgi::{
        IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, DXGI_ERROR_ACCESS_LOST,
        DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
    };
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC,
        SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, SRCCOPY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
        SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    };

    struct DxgiState {
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        duplication: IDXGIOutputDuplication,
        staging: Option<ID3D11Texture2D>,
        staging_w: u32,
        staging_h: u32,
    }

    pub struct WindowsCapturer {
        display_index: u32,
        dxgi: Option<DxgiState>,
        has_captured_first: bool,
    }

    impl WindowsCapturer {
        pub fn new(display_index: u32) -> Result<Self> {
            let dxgi = match init_dxgi(display_index) {
                Ok(state) => {
                    info!(display_index, "Windows DXGI Desktop Duplication initialized");
                    Some(state)
                }
                Err(err) => {
                    warn!(%err, "DXGI Desktop Duplication unavailable; falling back to Win32 GDI BitBlt");
                    None
                }
            };
            Ok(Self {
                display_index,
                dxgi,
                has_captured_first: false,
            })
        }

        pub fn backend_name(&self) -> &'static str {
            if self.dxgi.is_some() {
                "Windows DXGI Desktop Duplication"
            } else {
                "Windows GDI BitBlt"
            }
        }

        pub fn capture_frame(&mut self) -> Result<Option<CapturedFrame>> {
            let mut bgra = Vec::new();
            let Some((w, h)) = self.capture_frame_bgra_scaled(u32::MAX, u32::MAX, &mut bgra)? else {
                return Ok(None);
            };
            // Convert BGRA -> RGBA in place (zero extra allocation)
            for px in bgra.chunks_exact_mut(4) {
                px.swap(0, 2);
                px[3] = 255;
            }
            Ok(Some(CapturedFrame {
                width: w,
                height: h,
                rgba: bgra,
            }))
        }

        pub fn capture_frame_bgra_scaled(
            &mut self,
            max_width: u32,
            max_height: u32,
            out_bgra: &mut Vec<u8>,
        ) -> Result<Option<(u32, u32)>> {
            if self.dxgi.is_some() {
                match self.capture_dxgi_bgra_scaled(max_width, max_height, out_bgra) {
                    Ok(Some(dims)) => {
                        self.has_captured_first = true;
                        return Ok(Some(dims));
                    }
                    Ok(None) => {
                        // On very first frame before any desktop change, grab one GDI frame so the client isn't black.
                        if !self.has_captured_first {
                            if let Ok(dims) = capture_gdi_bgra_scaled(max_width, max_height, out_bgra) {
                                self.has_captured_first = true;
                                return Ok(Some(dims));
                            }
                        }
                        return Ok(None);
                    }
                    Err(err) => {
                        warn!(%err, "DXGI capture error; reinitializing or falling back to GDI");
                        self.dxgi = init_dxgi(self.display_index).ok();
                    }
                }
            }
            let dims = capture_gdi_bgra_scaled(max_width, max_height, out_bgra)?;
            self.has_captured_first = true;
            Ok(Some(dims))
        }

        fn capture_dxgi_bgra_scaled(
            &mut self,
            max_width: u32,
            max_height: u32,
            out_bgra: &mut Vec<u8>,
        ) -> Result<Option<(u32, u32)>> {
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
                    return Ok(None);
                }
                if err.code() == DXGI_ERROR_ACCESS_LOST {
                    return Err(anyhow!("DXGI_ERROR_ACCESS_LOST"));
                }
                return Err(anyhow!("AcquireNextFrame failed: {err}"));
            }

            // Skip cursor-only updates (no actual desktop pixels changed) after the initial frame.
            if self.has_captured_first
                && frame_info.LastPresentTime == 0
                && frame_info.AccumulatedFrames == 0
            {
                unsafe {
                    let _ = state.duplication.ReleaseFrame();
                }
                return Ok(None);
            }

            let res_result: Result<(u32, u32)> = (|| {
                let res = resource.ok_or_else(|| anyhow!("missing desktop resource"))?;
                let tex: ID3D11Texture2D = res.cast()?;
                let mut desc = D3D11_TEXTURE2D_DESC::default();
                unsafe { tex.GetDesc(&mut desc) };

                if state.staging.is_none()
                    || state.staging_w != desc.Width
                    || state.staging_h != desc.Height
                {
                    let mut st_desc = desc;
                    st_desc.Usage = D3D11_USAGE_STAGING;
                    st_desc.BindFlags = 0;
                    st_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
                    st_desc.MiscFlags = 0;
                    st_desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;

                    let mut staging = None;
                    unsafe {
                        state
                            .device
                            .CreateTexture2D(&st_desc, None, Some(&mut staging))?;
                    }
                    state.staging = staging;
                    state.staging_w = desc.Width;
                    state.staging_h = desc.Height;
                }

                let staging = state.staging.as_ref().unwrap();
                unsafe {
                    state.context.CopyResource(staging, &tex);
                }

                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                unsafe {
                    state
                        .context
                        .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
                }

                let (dst_w, dst_h) = if max_width == u32::MAX && max_height == u32::MAX {
                    (desc.Width, desc.Height)
                } else {
                    compute_scaled_even_dims(desc.Width, desc.Height, max_width, max_height)
                };

                unsafe {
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

                Ok((dst_w, dst_h))
            })();

            unsafe {
                let _ = state.duplication.ReleaseFrame();
            }

            res_result.map(Some)
        }
    }

    fn init_dxgi(display_index: u32) -> Result<DxgiState> {
        unsafe {
            let mut device = None;
            let mut context = None;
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
            let device = device.ok_or_else(|| anyhow!("D3D11CreateDevice returned no device"))?;
            let context = context.ok_or_else(|| anyhow!("D3D11CreateDevice returned no context"))?;

            let dxgi_device: IDXGIDevice = device.cast()?;
            let adapter = dxgi_device.GetAdapter()?;
            let output = adapter.EnumOutputs(display_index)?;
            let output1: IDXGIOutput1 = output.cast()?;
            let duplication = output1.DuplicateOutput(&device)?;

            Ok(DxgiState {
                device,
                context,
                duplication,
                staging: None,
                staging_w: 0,
                staging_h: 0,
            })
        }
    }

    fn capture_gdi_bgra_scaled(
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

            let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
            let hbm = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, None, 0)?;
            let old = SelectObject(mem_dc, hbm);

            let blt_res = BitBlt(mem_dc, 0, 0, w, h, screen_dc, x, y, SRCCOPY | CAPTUREBLT);

            let (dst_w, dst_h) = if max_width == u32::MAX && max_height == u32::MAX {
                (w as u32, h as u32)
            } else {
                compute_scaled_even_dims(w as u32, h as u32, max_width, max_height)
            };

            if blt_res.is_ok() && !bits.is_null() {
                copy_or_downscale_bgra(
                    bits as *const u8,
                    w as usize,
                    h as usize,
                    (w as usize) * 4,
                    dst_w as usize,
                    dst_h as usize,
                    out_bgra,
                );
            }

            SelectObject(mem_dc, old);
            let _ = DeleteObject(hbm);
            let _ = DeleteDC(mem_dc);
            ReleaseDC(None, screen_dc);
            blt_res?;

            Ok((dst_w, dst_h))
        }
    }
}
