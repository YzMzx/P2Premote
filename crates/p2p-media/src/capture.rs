use anyhow::Result;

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
        let max_w = max_width.max(16);
        let max_h = max_height.max(16);
        if self.width <= max_w && self.height <= max_h && self.width % 2 == 0 && self.height % 2 == 0
        {
            return self;
        }

        let scale_w = max_w as f32 / self.width.max(1) as f32;
        let scale_h = max_h as f32 / self.height.max(1) as f32;
        let scale = scale_w.min(scale_h).min(1.0);

        let dst_w = (((self.width as f32 * scale).round() as u32) & !1).max(16);
        let dst_h = (((self.height as f32 * scale).round() as u32) & !1).max(16);
        if dst_w == self.width && dst_h == self.height {
            return self;
        }

        let src_w = self.width as usize;
        let src_h = self.height as usize;
        let dw = dst_w as usize;
        let dh = dst_h as usize;
        let mut out = vec![0u8; dw * dh * 4];

        for y in 0..dh {
            let sy = (y * src_h) / dh;
            let src_row = sy * src_w * 4;
            let dst_row = y * dw * 4;
            for x in 0..dw {
                let sx = (x * src_w) / dw;
                let si = src_row + sx * 4;
                let di = dst_row + x * 4;
                out[di..di + 4].copy_from_slice(&self.rgba[si..si + 4]);
            }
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

    /// Captures the current desktop frame. Returns `Ok(None)` if DXGI reports no screen change
    /// within the short timeout (allowing the caller to reuse or skip duplicate frames).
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
                    rgba[i] = ((x as u32 * 255 / w) as u8).wrapping_add(shift);
                    rgba[i + 1] = (y as u32 * 255 / h) as u8;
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
}

#[cfg(target_os = "windows")]
mod win_impl {
    use super::CapturedFrame;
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
        last_frame: Option<CapturedFrame>,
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
                last_frame: None,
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
            if self.dxgi.is_some() {
                match self.capture_dxgi() {
                    Ok(Some(frame)) => {
                        self.last_frame = Some(frame.clone());
                        return Ok(Some(frame));
                    }
                    Ok(None) => {
                        // No desktop update yet; return cached frame if we have one for steady stream
                        return Ok(self.last_frame.clone());
                    }
                    Err(err) => {
                        warn!(%err, "DXGI capture error; reinitializing or falling back to GDI");
                        self.dxgi = init_dxgi(self.display_index).ok();
                    }
                }
            }
            let frame = capture_gdi()?;
            self.last_frame = Some(frame.clone());
            Ok(Some(frame))
        }

        fn capture_dxgi(&mut self) -> Result<Option<CapturedFrame>> {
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

            let res_result: Result<CapturedFrame> = (|| {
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

                let w = desc.Width as usize;
                let h = desc.Height as usize;
                let pitch = mapped.RowPitch as usize;
                let mut rgba = vec![0u8; w * h * 4];

                unsafe {
                    let base = mapped.pData as *const u8;
                    for y in 0..h {
                        let src_row = std::slice::from_raw_parts(base.add(y * pitch), w * 4);
                        let dst_row = &mut rgba[y * w * 4..(y + 1) * w * 4];
                        // BGRA -> RGBA
                        for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                            d[0] = s[2];
                            d[1] = s[1];
                            d[2] = s[0];
                            d[3] = 255;
                        }
                    }
                    state.context.Unmap(staging, 0);
                }

                Ok(CapturedFrame {
                    width: desc.Width,
                    height: desc.Height,
                    rgba,
                })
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

    fn capture_gdi() -> Result<CapturedFrame> {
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
                    biHeight: -h, // top-down DIB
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

            let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
            if blt_res.is_ok() && !bits.is_null() {
                let src = std::slice::from_raw_parts(bits as *const u8, rgba.len());
                for (s, d) in src.chunks_exact(4).zip(rgba.chunks_exact_mut(4)) {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = 255;
                }
            }

            SelectObject(mem_dc, old);
            let _ = DeleteObject(hbm);
            let _ = DeleteDC(mem_dc);
            ReleaseDC(None, screen_dc);
            blt_res?;

            Ok(CapturedFrame {
                width: w as u32,
                height: h as u32,
                rgba,
            })
        }
    }
}
