use bytemuck::{Pod, Zeroable};
use p2p_media::{DecodedGpuFrame, DecodedPixelFormat};
use wgpu::util::DeviceExt;

const RGBA_WGSL: &str = r#"
struct Uniforms {
    rect: vec4<f32>,   // ndc_x_min, ndc_y_min, ndc_x_max, ndc_y_max
    params: vec4<f32>, // unused for RGBA/cursor
};

@group(0) @binding(0) var video_tex: texture_2d<f32>;
@group(0) @binding(1) var video_sampler: sampler;
@group(0) @binding(2) var<uniform> u: Uniforms;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) idx: u32) -> VsOut {
    var uv = vec2<f32>(0.0, 0.0);
    if (idx == 1u) { uv = vec2<f32>(1.0, 0.0); }
    else if (idx == 2u) { uv = vec2<f32>(0.0, 1.0); }
    else if (idx == 3u) { uv = vec2<f32>(1.0, 1.0); }

    let x = mix(u.rect.x, u.rect.z, uv.x);
    let y = mix(u.rect.w, u.rect.y, uv.y); // flip Y: uv.y=0 top -> ndc_y_max
    var out: VsOut;
    out.pos = vec4<f32>(x, y, 0.0, 1.0);
    out.uv = uv;
    return out;
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    return textureSample(video_tex, video_sampler, in.uv);
}
"#;

const NV12_WGSL: &str = r#"
struct Uniforms {
    rect: vec4<f32>,   // ndc_x_min, ndc_y_min, ndc_x_max, ndc_y_max
    params: vec4<f32>, // x = is_bt709 (1.0/0.0), y = surface_is_srgb (1.0/0.0)
};

@group(0) @binding(0) var y_tex: texture_2d<f32>;
@group(0) @binding(1) var uv_tex: texture_2d<f32>;
@group(0) @binding(2) var video_sampler: sampler;
@group(0) @binding(3) var<uniform> u: Uniforms;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) idx: u32) -> VsOut {
    var uv = vec2<f32>(0.0, 0.0);
    if (idx == 1u) { uv = vec2<f32>(1.0, 0.0); }
    else if (idx == 2u) { uv = vec2<f32>(0.0, 1.0); }
    else if (idx == 3u) { uv = vec2<f32>(1.0, 1.0); }

    let x = mix(u.rect.x, u.rect.z, uv.x);
    let y = mix(u.rect.w, u.rect.y, uv.y);
    var out: VsOut;
    out.pos = vec4<f32>(x, y, 0.0, 1.0);
    out.uv = uv;
    return out;
}

fn srgb_to_linear(c: vec3<f32>) -> vec3<f32> {
    let low = c / 12.92;
    let high = pow((c + vec3<f32>(0.055)) / 1.055, vec3<f32>(2.4));
    return select(low, high, c > vec3<f32>(0.04045));
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let y_raw = textureSample(y_tex, video_sampler, in.uv).r;
    let uv_raw = textureSample(uv_tex, video_sampler, in.uv).rg;

    // Limited-range Y (16..235) and Cb/Cr (16..240)
    let y = (y_raw - 0.0627451) * 1.1643836;
    let cb = (uv_raw.x - 0.5019608) * 1.1383929;
    let cr = (uv_raw.y - 0.5019608) * 1.1383929;

    var rgb: vec3<f32>;
    if (u.params.x > 0.5) {
        // BT.709 (HD / GPU VideoProcessorBlt default)
        rgb = vec3<f32>(
            y + 1.5748 * cr,
            y - 0.187324 * cb - 0.468124 * cr,
            y + 1.8556 * cb,
        );
    } else {
        // BT.601 (SD / fallback)
        rgb = vec3<f32>(
            y + 1.402 * cr,
            y - 0.344136 * cb - 0.714136 * cr,
            y + 1.772 * cb,
        );
    }
    rgb = clamp(rgb, vec3<f32>(0.0), vec3<f32>(1.0));

    // Convert sRGB -> linear when rendering into an sRGB swapchain so GPU hardware encodes sRGB once.
    if (u.params.y > 0.5) {
        rgb = srgb_to_linear(rgb);
    }
    return vec4<f32>(rgb, 1.0);
}
"#;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Pod, Zeroable)]
struct VideoUniforms {
    rect: [f32; 4],
    params: [f32; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveVideoMode {
    None,
    Rgba,
    Nv12,
}

/// Fitted physical pixel rectangle where the remote desktop video is drawn inside the window.
#[derive(Debug, Clone, Copy)]
pub struct VideoViewportRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl VideoViewportRect {
    /// Maps window physical pixel coordinates into normalized 0..=65535 remote desktop coordinates.
    pub fn map_to_normalized(&self, px: f32, py: f32) -> Option<(u16, u16)> {
        if self.w <= 1.0 || self.h <= 1.0 {
            return None;
        }
        if px < self.x || px > self.x + self.w || py < self.y || py > self.y + self.h {
            return None;
        }
        let nx = ((px - self.x) / self.w).clamp(0.0, 1.0);
        let ny = ((py - self.y) / self.h).clamp(0.0, 1.0);
        Some(((nx * 65535.0).round() as u16, (ny * 65535.0).round() as u16))
    }
}

/// Native GPU wgpu video renderer supporting direct dual-texture NV12 (R8 + RG8 -> BT.709/BT.601
/// WGSL shader), RGBA fallback (JPEG/RawRgba), and alpha-blended hardware cursor overlay.
pub struct WgpuVideoRenderer {
    rgba_pipeline: wgpu::RenderPipeline,
    nv12_pipeline: wgpu::RenderPipeline,
    cursor_pipeline: wgpu::RenderPipeline,
    rgba_bgl: wgpu::BindGroupLayout,
    nv12_bgl: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    uniform_buf: wgpu::Buffer,
    surface_is_srgb: bool,
    // RGBA video surface (JPEG / RawRgba)
    rgba_texture: wgpu::Texture,
    rgba_bind_group: wgpu::BindGroup,
    rgba_dims: (u32, u32),
    // Native NV12 video surfaces (H.264 DXVA / SW): Y (R8Unorm WxH) + UV (Rg8Unorm W/2 x H/2)
    y_texture: wgpu::Texture,
    uv_texture: wgpu::Texture,
    nv12_bind_group: wgpu::BindGroup,
    nv12_dims: (u32, u32),
    nv12_is_bt709: bool,
    // Active video dimensions & cached uniform state
    active_mode: ActiveVideoMode,
    frame_width: u32,
    frame_height: u32,
    last_uniforms: Option<VideoUniforms>,
    // Remote hardware cursor GPU overlay (updated at 60-144Hz independently of static video frames)
    cursor_uniform_buf: wgpu::Buffer,
    cursor_texture: wgpu::Texture,
    cursor_bind_group: wgpu::BindGroup,
    cursor_width: u32,
    cursor_height: u32,
    cursor_hotspot: (f32, f32),
    has_cursor_shape: bool,
    cursor_visible: bool,
    last_cursor_ndc_rect: Option<[f32; 4]>,
}

impl WgpuVideoRenderer {
    pub fn new(
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        surface_format: wgpu::TextureFormat,
    ) -> Self {
        let surface_is_srgb = surface_format.is_srgb();
        let rgba_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("p2p-video-rgba-shader"),
            source: wgpu::ShaderSource::Wgsl(RGBA_WGSL.into()),
        });
        let nv12_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("p2p-video-nv12-shader"),
            source: wgpu::ShaderSource::Wgsl(NV12_WGSL.into()),
        });

        let rgba_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("p2p-video-rgba-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
            ],
        });

        let nv12_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("p2p-video-nv12-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
            ],
        });

        let rgba_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("p2p-video-rgba-layout"),
            bind_group_layouts: &[&rgba_bgl],
            push_constant_ranges: &[],
        });
        let nv12_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("p2p-video-nv12-layout"),
            bind_group_layouts: &[&nv12_bgl],
            push_constant_ranges: &[],
        });

        let rgba_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("p2p-video-rgba-pipeline"),
            layout: Some(&rgba_layout),
            vertex: wgpu::VertexState {
                module: &rgba_shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &rgba_shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: surface_format,
                    blend: Some(wgpu::BlendState::REPLACE),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: Default::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleStrip,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });

        let nv12_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("p2p-video-nv12-pipeline"),
            layout: Some(&nv12_layout),
            vertex: wgpu::VertexState {
                module: &nv12_shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &nv12_shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: surface_format,
                    blend: Some(wgpu::BlendState::REPLACE),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: Default::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleStrip,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });

        let cursor_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("p2p-cursor-pipeline"),
            layout: Some(&rgba_layout),
            vertex: wgpu::VertexState {
                module: &rgba_shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &rgba_shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: surface_format,
                    blend: Some(wgpu::BlendState::ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: Default::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleStrip,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });

        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("p2p-video-sampler"),
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            mipmap_filter: wgpu::FilterMode::Nearest,
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            ..Default::default()
        });

        let init_uniform = VideoUniforms {
            rect: [-1.0, -1.0, 1.0, 1.0],
            params: [1.0, if surface_is_srgb { 1.0 } else { 0.0 }, 0.0, 0.0],
        };
        let uniform_buf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("p2p-video-rect-uniform"),
            contents: bytemuck::bytes_of(&init_uniform),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        });
        let cursor_uniform_buf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("p2p-cursor-rect-uniform"),
            contents: bytemuck::bytes_of(&VideoUniforms {
                rect: [-2.0, -2.0, -2.0, -2.0],
                params: [0.0; 4],
            }),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        });

        let (rgba_texture, rgba_bind_group) =
            Self::create_rgba_texture_and_bg(device, &rgba_bgl, &sampler, &uniform_buf, 2, 2);
        let blank = [18u8, 22, 30, 255].repeat(4);
        queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &rgba_texture,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            &blank,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(8),
                rows_per_image: Some(2),
            },
            wgpu::Extent3d {
                width: 2,
                height: 2,
                depth_or_array_layers: 1,
            },
        );

        let (y_texture, uv_texture, nv12_bind_group) =
            Self::create_nv12_textures_and_bg(device, &nv12_bgl, &sampler, &uniform_buf, 2, 2);

        let (cursor_texture, cursor_bind_group) = Self::create_rgba_texture_and_bg(
            device,
            &rgba_bgl,
            &sampler,
            &cursor_uniform_buf,
            2,
            2,
        );

        Self {
            rgba_pipeline,
            nv12_pipeline,
            cursor_pipeline,
            rgba_bgl,
            nv12_bgl,
            sampler,
            uniform_buf,
            surface_is_srgb,
            rgba_texture,
            rgba_bind_group,
            rgba_dims: (2, 2),
            y_texture,
            uv_texture,
            nv12_bind_group,
            nv12_dims: (2, 2),
            nv12_is_bt709: true,
            active_mode: ActiveVideoMode::None,
            frame_width: 2,
            frame_height: 2,
            last_uniforms: None,
            cursor_uniform_buf,
            cursor_texture,
            cursor_bind_group,
            cursor_width: 2,
            cursor_height: 2,
            cursor_hotspot: (0.0, 0.0),
            has_cursor_shape: false,
            cursor_visible: false,
            last_cursor_ndc_rect: None,
        }
    }

    fn create_rgba_texture_and_bg(
        device: &wgpu::Device,
        bgl: &wgpu::BindGroupLayout,
        sampler: &wgpu::Sampler,
        uniform_buf: &wgpu::Buffer,
        width: u32,
        height: u32,
    ) -> (wgpu::Texture, wgpu::BindGroup) {
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("p2p-remote-desktop-rgba-tex"),
            size: wgpu::Extent3d {
                width: width.max(1),
                height: height.max(1),
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8UnormSrgb,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("p2p-video-rgba-bg"),
            layout: bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::TextureView(&view),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::Sampler(sampler),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: uniform_buf.as_entire_binding(),
                },
            ],
        });
        (texture, bind_group)
    }

    fn create_nv12_textures_and_bg(
        device: &wgpu::Device,
        bgl: &wgpu::BindGroupLayout,
        sampler: &wgpu::Sampler,
        uniform_buf: &wgpu::Buffer,
        width: u32,
        height: u32,
    ) -> (wgpu::Texture, wgpu::Texture, wgpu::BindGroup) {
        let w = width.max(2);
        let h = height.max(2);
        let uv_w = (w / 2).max(1);
        let uv_h = (h / 2).max(1);

        let y_tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("p2p-remote-desktop-y-tex"),
            size: wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::R8Unorm,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let uv_tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("p2p-remote-desktop-uv-tex"),
            size: wgpu::Extent3d {
                width: uv_w,
                height: uv_h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rg8Unorm,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let y_view = y_tex.create_view(&wgpu::TextureViewDescriptor::default());
        let uv_view = uv_tex.create_view(&wgpu::TextureViewDescriptor::default());

        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("p2p-video-nv12-bg"),
            layout: bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::TextureView(&y_view),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&uv_view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(sampler),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: uniform_buf.as_entire_binding(),
                },
            ],
        });
        (y_tex, uv_tex, bind_group)
    }

    /// Uploads a decoded NV12 or RGBA video frame to GPU textures.
    /// NV12 uploads Y (R8Unorm) + UV (Rg8Unorm) directly — 62.5% less PCIe bandwidth than RGBA.
    pub fn upload_gpu_frame(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        frame: &DecodedGpuFrame,
    ) {
        let width = frame.width;
        let height = frame.height;
        if width == 0 || height == 0 {
            return;
        }
        match frame.format {
            DecodedPixelFormat::Nv12 {
                y_stride,
                uv_offset,
                is_bt709,
            } => {
                let y_bytes_needed = (y_stride as usize).saturating_mul(height as usize);
                let uv_h = height / 2;
                let uv_w = width / 2;
                let uv_bytes_needed = (y_stride as usize).saturating_mul(uv_h as usize);
                if uv_w == 0
                    || uv_h == 0
                    || uv_offset < y_bytes_needed
                    || frame.data.len() < uv_offset + uv_bytes_needed
                {
                    return;
                }
                if self.nv12_dims != (width, height) {
                    let (y_tex, uv_tex, bg) = Self::create_nv12_textures_and_bg(
                        device,
                        &self.nv12_bgl,
                        &self.sampler,
                        &self.uniform_buf,
                        width,
                        height,
                    );
                    self.y_texture = y_tex;
                    self.uv_texture = uv_tex;
                    self.nv12_bind_group = bg;
                    self.nv12_dims = (width, height);
                }
                queue.write_texture(
                    wgpu::TexelCopyTextureInfo {
                        texture: &self.y_texture,
                        mip_level: 0,
                        origin: wgpu::Origin3d::ZERO,
                        aspect: wgpu::TextureAspect::All,
                    },
                    &frame.data[..y_bytes_needed],
                    wgpu::TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(y_stride),
                        rows_per_image: Some(height),
                    },
                    wgpu::Extent3d {
                        width,
                        height,
                        depth_or_array_layers: 1,
                    },
                );
                queue.write_texture(
                    wgpu::TexelCopyTextureInfo {
                        texture: &self.uv_texture,
                        mip_level: 0,
                        origin: wgpu::Origin3d::ZERO,
                        aspect: wgpu::TextureAspect::All,
                    },
                    &frame.data[uv_offset..uv_offset + uv_bytes_needed],
                    wgpu::TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(y_stride),
                        rows_per_image: Some(uv_h),
                    },
                    wgpu::Extent3d {
                        width: uv_w,
                        height: uv_h,
                        depth_or_array_layers: 1,
                    },
                );
                self.nv12_is_bt709 = is_bt709;
                self.frame_width = width;
                self.frame_height = height;
                self.active_mode = ActiveVideoMode::Nv12;
            }
            DecodedPixelFormat::Rgba => {
                let needed = (width as usize).saturating_mul(height as usize).saturating_mul(4);
                if frame.data.len() < needed {
                    return;
                }
                if self.rgba_dims != (width, height) {
                    let (tex, bg) = Self::create_rgba_texture_and_bg(
                        device,
                        &self.rgba_bgl,
                        &self.sampler,
                        &self.uniform_buf,
                        width,
                        height,
                    );
                    self.rgba_texture = tex;
                    self.rgba_bind_group = bg;
                    self.rgba_dims = (width, height);
                }
                queue.write_texture(
                    wgpu::TexelCopyTextureInfo {
                        texture: &self.rgba_texture,
                        mip_level: 0,
                        origin: wgpu::Origin3d::ZERO,
                        aspect: wgpu::TextureAspect::All,
                    },
                    &frame.data[..needed],
                    wgpu::TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(width * 4),
                        rows_per_image: Some(height),
                    },
                    wgpu::Extent3d {
                        width,
                        height,
                        depth_or_array_layers: 1,
                    },
                );
                self.frame_width = width;
                self.frame_height = height;
                self.active_mode = ActiveVideoMode::Rgba;
            }
        }
    }

    /// Uploads a new RGBA8888 remote hardware pointer shape texture.
    pub fn upload_cursor_shape(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        width: u32,
        height: u32,
        hotspot_x: u16,
        hotspot_y: u16,
        rgba: &[u8],
    ) {
        if width == 0 || height == 0 || rgba.len() < (width as usize * height as usize * 4) {
            return;
        }
        if width != self.cursor_width || height != self.cursor_height {
            let (tex, bg) = Self::create_rgba_texture_and_bg(
                device,
                &self.rgba_bgl,
                &self.sampler,
                &self.cursor_uniform_buf,
                width,
                height,
            );
            self.cursor_texture = tex;
            self.cursor_bind_group = bg;
            self.cursor_width = width;
            self.cursor_height = height;
        }
        queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &self.cursor_texture,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            &rgba[..(width as usize * height as usize * 4)],
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(width * 4),
                rows_per_image: Some(height),
            },
            wgpu::Extent3d {
                width,
                height,
                depth_or_array_layers: 1,
            },
        );
        self.cursor_hotspot = (hotspot_x as f32, hotspot_y as f32);
        self.has_cursor_shape = true;
    }

    /// Updates remote hardware pointer screen position inside the active video viewport.
    pub fn update_cursor_position(
        &mut self,
        queue: &wgpu::Queue,
        win_w: u32,
        win_h: u32,
        viewport: VideoViewportRect,
        visible: bool,
        x_norm: u16,
        y_norm: u16,
        scale_factor: f32,
    ) {
        self.cursor_visible = visible;
        if !visible || !self.has_cursor_shape || win_w == 0 || win_h == 0 {
            return;
        }
        let cx = viewport.x + (x_norm as f32 / 65535.0) * viewport.w;
        let cy = viewport.y + (y_norm as f32 / 65535.0) * viewport.h;
        let sf = scale_factor.clamp(0.75, 2.0);
        let cw = self.cursor_width as f32 * sf;
        let ch = self.cursor_height as f32 * sf;
        let hx = self.cursor_hotspot.0 * sf;
        let hy = self.cursor_hotspot.1 * sf;

        let x0 = cx - hx;
        let y0 = cy - hy;
        let wf = win_w as f32;
        let hf = win_h as f32;
        let rect = [
            (x0 / wf) * 2.0 - 1.0,
            1.0 - ((y0 + ch) / hf) * 2.0,
            ((x0 + cw) / wf) * 2.0 - 1.0,
            1.0 - (y0 / hf) * 2.0,
        ];
        if self.last_cursor_ndc_rect != Some(rect) {
            queue.write_buffer(
                &self.cursor_uniform_buf,
                0,
                bytemuck::bytes_of(&VideoUniforms {
                    rect,
                    params: [0.0; 4],
                }),
            );
            self.last_cursor_ndc_rect = Some(rect);
        }
    }

    pub fn has_frame(&self) -> bool {
        self.active_mode != ActiveVideoMode::None
    }

    #[allow(dead_code)]
    pub fn frame_size(&self) -> (u32, u32) {
        (self.frame_width, self.frame_height)
    }

    /// Computes fitted physical viewport rectangle below `top_inset_px` and updates GPU uniform
    /// ONLY when the NDC rect or NV12 color-space parameters actually change.
    pub fn compute_viewport(
        &mut self,
        queue: &wgpu::Queue,
        win_w: u32,
        win_h: u32,
        top_inset_px: f32,
    ) -> VideoViewportRect {
        let avail_w = (win_w as f32).max(1.0);
        let avail_h = ((win_h as f32) - top_inset_px).max(1.0);
        let frame_aspect = self.frame_width as f32 / (self.frame_height as f32).max(1.0);
        let avail_aspect = avail_w / avail_h;

        let (draw_w, draw_h) = if avail_aspect > frame_aspect {
            (avail_h * frame_aspect, avail_h)
        } else {
            (avail_w, avail_w / frame_aspect)
        };
        let x = (avail_w - draw_w) * 0.5;
        let y = top_inset_px + (avail_h - draw_h) * 0.5;

        let wf = (win_w as f32).max(1.0);
        let hf = (win_h as f32).max(1.0);
        let ndc_x0 = (x / wf) * 2.0 - 1.0;
        let ndc_x1 = ((x + draw_w) / wf) * 2.0 - 1.0;
        let ndc_y1 = 1.0 - (y / hf) * 2.0;
        let ndc_y0 = 1.0 - ((y + draw_h) / hf) * 2.0;

        let uniforms = VideoUniforms {
            rect: [ndc_x0, ndc_y0, ndc_x1, ndc_y1],
            params: [
                if self.nv12_is_bt709 { 1.0 } else { 0.0 },
                if self.surface_is_srgb { 1.0 } else { 0.0 },
                0.0,
                0.0,
            ],
        };
        if self.last_uniforms != Some(uniforms) {
            queue.write_buffer(&self.uniform_buf, 0, bytemuck::bytes_of(&uniforms));
            self.last_uniforms = Some(uniforms);
        }

        VideoViewportRect {
            x,
            y,
            w: draw_w,
            h: draw_h,
        }
    }

    /// Draws the active NV12/RGBA video frame + hardware cursor overlay inside the shared RenderPass.
    pub fn render(&self, pass: &mut wgpu::RenderPass<'_>) {
        match self.active_mode {
            ActiveVideoMode::Nv12 => {
                pass.set_pipeline(&self.nv12_pipeline);
                pass.set_bind_group(0, &self.nv12_bind_group, &[]);
                pass.draw(0..4, 0..1);
            }
            ActiveVideoMode::Rgba => {
                pass.set_pipeline(&self.rgba_pipeline);
                pass.set_bind_group(0, &self.rgba_bind_group, &[]);
                pass.draw(0..4, 0..1);
            }
            ActiveVideoMode::None => return,
        }

        if self.has_cursor_shape && self.cursor_visible {
            pass.set_pipeline(&self.cursor_pipeline);
            pass.set_bind_group(0, &self.cursor_bind_group, &[]);
            pass.draw(0..4, 0..1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wgsl_nv12_and_rgba_pipelines_compile_on_wgpu() {
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor::default());
        let Some(adapter) = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            compatible_surface: None,
            force_fallback_adapter: false,
        })) else {
            // Headless CI runner without GPU adapter
            return;
        };
        let Ok((device, queue)) = pollster::block_on(adapter.request_device(
            &wgpu::DeviceDescriptor::default(),
            None,
        )) else {
            return;
        };
        let mut renderer =
            WgpuVideoRenderer::new(&device, &queue, wgpu::TextureFormat::Bgra8UnormSrgb);
        let nv12 = DecodedGpuFrame {
            width: 64,
            height: 36,
            format: DecodedPixelFormat::Nv12 {
                y_stride: 64,
                uv_offset: 64 * 36,
                is_bt709: true,
            },
            data: vec![128u8; 64 * 36 * 3 / 2],
        };
        renderer.upload_gpu_frame(&device, &queue, &nv12);
        assert!(renderer.has_frame());
        assert_eq!(renderer.frame_size(), (64, 36));
        let vp = renderer.compute_viewport(&queue, 1280, 720, 36.0);
        assert!(vp.y >= 36.0 && vp.w > 0.0 && vp.h > 0.0);
        let mapped = vp.map_to_normalized(vp.x + vp.w * 0.5, vp.y + vp.h * 0.5);
        assert_eq!(mapped, Some((32768, 32768)));
    }
}
