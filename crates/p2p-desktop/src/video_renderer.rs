use bytemuck::{Pod, Zeroable};
use wgpu::util::DeviceExt;

const VIDEO_WGSL: &str = r#"
struct Uniforms {
    rect: vec4<f32>, // ndc_x_min, ndc_y_min, ndc_x_max, ndc_y_max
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

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct RectUniform {
    rect: [f32; 4],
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

/// Native GPU wgpu video texture uploader, aspect-preserving renderer & hardware cursor overlay.
pub struct WgpuVideoRenderer {
    pipeline: wgpu::RenderPipeline,
    cursor_pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    uniform_buf: wgpu::Buffer,
    texture: wgpu::Texture,
    bind_group: wgpu::BindGroup,
    frame_width: u32,
    frame_height: u32,
    has_frame: bool,
    last_ndc_rect: Option<[f32; 4]>,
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
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("p2p-video-shader"),
            source: wgpu::ShaderSource::Wgsl(VIDEO_WGSL.into()),
        });

        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("p2p-video-bgl"),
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
                    visibility: wgpu::ShaderStages::VERTEX,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
            ],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("p2p-video-pl"),
            bind_group_layouts: &[&bind_group_layout],
            push_constant_ranges: &[],
        });

        let make_pipeline = |label: &str, blend: wgpu::BlendState| {
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some(label),
                layout: Some(&pipeline_layout),
                vertex: wgpu::VertexState {
                    module: &shader,
                    entry_point: Some("vs_main"),
                    buffers: &[],
                    compilation_options: Default::default(),
                },
                fragment: Some(wgpu::FragmentState {
                    module: &shader,
                    entry_point: Some("fs_main"),
                    targets: &[Some(wgpu::ColorTargetState {
                        format: surface_format,
                        blend: Some(blend),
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
            })
        };

        let pipeline = make_pipeline("p2p-video-pipeline", wgpu::BlendState::REPLACE);
        let cursor_pipeline =
            make_pipeline("p2p-cursor-pipeline", wgpu::BlendState::ALPHA_BLENDING);

        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("p2p-video-sampler"),
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            ..Default::default()
        });

        let uniform_buf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("p2p-video-rect-uniform"),
            contents: bytemuck::bytes_of(&RectUniform {
                rect: [-1.0, -1.0, 1.0, 1.0],
            }),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        });

        let cursor_uniform_buf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("p2p-cursor-rect-uniform"),
            contents: bytemuck::bytes_of(&RectUniform {
                rect: [-2.0, -2.0, -2.0, -2.0],
            }),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        });

        let (texture, bind_group) = Self::create_texture_and_bg(
            device,
            &bind_group_layout,
            &sampler,
            &uniform_buf,
            2,
            2,
        );
        let blank = [18u8, 22, 30, 255].repeat(4);
        queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &texture,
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

        let (cursor_texture, cursor_bind_group) = Self::create_texture_and_bg(
            device,
            &bind_group_layout,
            &sampler,
            &cursor_uniform_buf,
            2,
            2,
        );

        Self {
            pipeline,
            cursor_pipeline,
            bind_group_layout,
            sampler,
            uniform_buf,
            texture,
            bind_group,
            frame_width: 2,
            frame_height: 2,
            has_frame: false,
            last_ndc_rect: None,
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

    fn create_texture_and_bg(
        device: &wgpu::Device,
        bgl: &wgpu::BindGroupLayout,
        sampler: &wgpu::Sampler,
        uniform_buf: &wgpu::Buffer,
        width: u32,
        height: u32,
    ) -> (wgpu::Texture, wgpu::BindGroup) {
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("p2p-remote-desktop-tex"),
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
            label: Some("p2p-video-bg"),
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

    pub fn upload_frame(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        width: u32,
        height: u32,
        rgba: &[u8],
    ) {
        if width == 0 || height == 0 || rgba.len() < (width as usize * height as usize * 4) {
            return;
        }
        if width != self.frame_width || height != self.frame_height {
            let (tex, bg) = Self::create_texture_and_bg(
                device,
                &self.bind_group_layout,
                &self.sampler,
                &self.uniform_buf,
                width,
                height,
            );
            self.texture = tex;
            self.bind_group = bg;
            self.frame_width = width;
            self.frame_height = height;
        }
        queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &self.texture,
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
        self.has_frame = true;
    }

    /// Uploads a new remote hardware pointer RGBA bitmap to the GPU overlay texture.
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
            let (tex, bg) = Self::create_texture_and_bg(
                device,
                &self.bind_group_layout,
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
        let cw = self.cursor_width as f32 * scale_factor.clamp(0.75, 2.0);
        let ch = self.cursor_height as f32 * scale_factor.clamp(0.75, 2.0);
        let hx = self.cursor_hotspot.0 * scale_factor.clamp(0.75, 2.0);
        let hy = self.cursor_hotspot.1 * scale_factor.clamp(0.75, 2.0);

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
                bytemuck::bytes_of(&RectUniform { rect }),
            );
            self.last_cursor_ndc_rect = Some(rect);
        }
    }

    pub fn has_frame(&self) -> bool {
        self.has_frame
    }

    #[allow(dead_code)]
    pub fn frame_size(&self) -> (u32, u32) {
        (self.frame_width, self.frame_height)
    }

    /// Computes fitted physical viewport rectangle below `top_inset_px` and updates GPU uniform.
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

        let rect = [ndc_x0, ndc_y0, ndc_x1, ndc_y1];
        if self.last_ndc_rect != Some(rect) {
            queue.write_buffer(
                &self.uniform_buf,
                0,
                bytemuck::bytes_of(&RectUniform { rect }),
            );
            self.last_ndc_rect = Some(rect);
        }

        VideoViewportRect {
            x,
            y,
            w: draw_w,
            h: draw_h,
        }
    }

    pub fn render<'a>(&'a self, pass: &mut wgpu::RenderPass<'a>) {
        if !self.has_frame {
            return;
        }
        pass.set_pipeline(&self.pipeline);
        pass.set_bind_group(0, &self.bind_group, &[]);
        pass.draw(0..4, 0..1);

        if self.has_cursor_shape && self.cursor_visible {
            pass.set_pipeline(&self.cursor_pipeline);
            pass.set_bind_group(0, &self.cursor_bind_group, &[]);
            pass.draw(0..4, 0..1);
        }
    }
}
