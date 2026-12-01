mod key_map;
mod session_worker;
mod video_renderer;

use clap::Parser;
use key_map::map_physical_key;
use p2p_media::VideoEncoderPreference;
use p2p_proto::app::{MouseButton, ReliableInputEvent};
use session_worker::{
    spawn_session_worker, AppMode, SessionParams, SharedSessionState, UiToWorkerCmd, WorkerHandle,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;
use video_renderer::{VideoViewportRect, WgpuVideoRenderer};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, MouseButton as WinitMouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::window::{Window, WindowId};

#[derive(Parser, Debug)]
#[command(
    name = "p2p-desktop",
    about = "P2Premote native wgpu remote-desktop client & host UI"
)]
struct Args {
    /// Initial mode: client or host
    #[arg(long, default_value = "client")]
    mode: String,
    #[arg(long)]
    signal: Option<String>,
    #[arg(long)]
    probe_v4: Option<String>,
    #[arg(long)]
    probe_v6: Option<String>,
    #[arg(long)]
    server_fp: Option<String>,
    #[arg(long)]
    peer_id: Option<String>,
    #[arg(long)]
    target: Option<String>,
    #[arg(long)]
    secret: Option<String>,
    #[arg(long)]
    download_dir: Option<PathBuf>,
    /// Automatically start Host/Client session on window launch
    #[arg(long, default_value_t = false)]
    auto_start: bool,
}

struct GpuState {
    window: Arc<Window>,
    surface: wgpu::Surface<'static>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    surface_config: wgpu::SurfaceConfiguration,
    video_renderer: WgpuVideoRenderer,
    egui_ctx: egui::Context,
    egui_state: egui_winit::State,
    egui_renderer: egui_wgpu::Renderer,
    last_frame_gen: u64,
    last_viewport: VideoViewportRect,
}

struct DesktopApp {
    params: SessionParams,
    auto_start: bool,
    shared: Arc<SharedSessionState>,
    worker: Option<WorkerHandle>,
    gpu: Option<GpuState>,
    cursor_phys: (f32, f32),
    input_seq: AtomicU32,
    hud_expanded: bool,
}

impl DesktopApp {
    fn new(params: SessionParams, auto_start: bool) -> Self {
        Self {
            params,
            auto_start,
            shared: Arc::new(SharedSessionState::default()),
            worker: None,
            gpu: None,
            cursor_phys: (0.0, 0.0),
            input_seq: AtomicU32::new(1),
            hud_expanded: true,
        }
    }

    fn start_session(&mut self) {
        if let Some(w) = self.worker.take() {
            w.stop();
        }
        let handle = spawn_session_worker(self.params.clone(), Arc::clone(&self.shared));
        self.worker = Some(handle);
    }

    fn stop_session(&mut self) {
        if let Some(w) = self.worker.take() {
            w.stop();
        }
    }

    fn is_controlling_remote(&self) -> bool {
        self.params.mode == AppMode::Client
            && self.shared.connected.load(Ordering::Relaxed)
            && self.worker.is_some()
    }

    fn render_frame(&mut self) {
        let mut start_clicked = false;
        let mut stop_clicked = false;
        let mut req_kf = false;
        let mut toggle_audio: Option<bool> = None;

        let Some(gpu) = self.gpu.as_mut() else {
            return;
        };

        // Upload newest decoded remote video frame directly to wgpu GPU texture
        let gen = self.shared.frame_generation.load(Ordering::Acquire);
        if gen != gpu.last_frame_gen {
            if let Some(frame) = self.shared.latest_frame.lock().take() {
                gpu.video_renderer.upload_frame(
                    &gpu.device,
                    &gpu.queue,
                    frame.width,
                    frame.height,
                    &frame.rgba,
                );
                gpu.last_frame_gen = gen;
            }
        }

        let win_size = gpu.window.inner_size();
        if win_size.width == 0 || win_size.height == 0 {
            return;
        }
        let scale_factor = gpu.window.scale_factor() as f32;
        let top_bar_logical = if self.shared.connected.load(Ordering::Relaxed)
            && self.params.mode == AppMode::Client
        {
            if self.hud_expanded { 36.0 } else { 22.0 }
        } else {
            0.0
        };
        gpu.last_viewport = gpu.video_renderer.compute_viewport(
            &gpu.queue,
            win_size.width,
            win_size.height,
            top_bar_logical * scale_factor,
        );

        let raw_input = gpu.egui_state.take_egui_input(&gpu.window);
        let running = self.shared.running.load(Ordering::Relaxed);
        let connected = self.shared.connected.load(Ordering::Relaxed);
        let audio_enabled = self.shared.audio_enabled.load(Ordering::Relaxed);
        let status = self.shared.status_text.lock().clone();
        let tls_str = self.shared.tls_summary.lock().clone();
        let path_str = self.shared.active_path_summary.lock().clone();
        let codec_str = self.shared.codec_summary.lock().clone();
        let rtt_ms = *self.shared.rtt_ms.lock();
        let fps = *self.shared.fps.lock();
        let mbps = *self.shared.mbps.lock();

        let full_output = gpu.egui_ctx.run(raw_input, |ctx| {
            if connected && self.params.mode == AppMode::Client {
                // Compact top HUD bar over native wgpu remote desktop canvas
                egui::TopBottomPanel::top("remote_hud")
                    .frame(
                        egui::Frame::NONE
                            .fill(egui::Color32::from_rgba_unmultiplied(16, 20, 28, 225))
                            .inner_margin(egui::Margin::symmetric(10, 5)),
                    )
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            if ui
                                .small_button(if self.hud_expanded { "▲" } else { "▼" })
                                .clicked()
                            {
                                self.hud_expanded = !self.hud_expanded;
                            }
                            ui.colored_label(egui::Color32::from_rgb(80, 220, 140), "TLS 1.3");
                            ui.separator();
                            ui.label(format!("Path: {path_str}"));
                            if self.hud_expanded {
                                ui.separator();
                                ui.label(match rtt_ms {
                                    Some(ms) => format!("RTT: {ms:.1} ms"),
                                    None => "RTT: --".into(),
                                });
                                ui.separator();
                                ui.label(format!("{fps:.1} FPS | {mbps:.2} Mbps | {codec_str}"));
                                ui.separator();
                                if ui.button("Keyframe").clicked() {
                                    req_kf = true;
                                }
                                let aud_lbl = if audio_enabled { "Audio: ON" } else { "Audio: MUTE" };
                                if ui.button(aud_lbl).clicked() {
                                    toggle_audio = Some(!audio_enabled);
                                }
                                ui.label("Drag & drop files to transfer");
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .button(
                                        egui::RichText::new("Disconnect")
                                            .color(egui::Color32::from_rgb(255, 110, 110)),
                                    )
                                    .clicked()
                                {
                                    stop_clicked = true;
                                }
                            });
                        });
                    });
            } else {
                // Full Launcher / Host Status Panel
                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::NONE
                            .fill(egui::Color32::from_rgb(18, 22, 30))
                            .inner_margin(egui::Margin::same(20)),
                    )
                    .show(ctx, |ui| {
                        ui.heading(
                            egui::RichText::new("P2Premote — Native wgpu TLS 1.3 QUIC Remote Desktop")
                                .size(22.0)
                                .color(egui::Color32::WHITE),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(&status)
                                .color(egui::Color32::from_rgb(130, 210, 255)),
                        );
                        ui.add_space(12.0);

                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut self.params.mode,
                                AppMode::Client,
                                "Client (Control Remote PC)",
                            );
                            ui.selectable_value(
                                &mut self.params.mode,
                                AppMode::Host,
                                "Host (Share This Desktop)",
                            );
                        });
                        ui.separator();

                        egui::Grid::new("conn_grid")
                            .num_columns(2)
                            .spacing([12.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Signal Server (TCP TLS 1.3):");
                                ui.add_enabled(
                                    !running,
                                    egui::TextEdit::singleline(&mut self.params.signal_addr)
                                        .desired_width(340.0),
                                );
                                ui.end_row();

                                ui.label("IPv4 Probe (UDP):");
                                ui.add_enabled(
                                    !running,
                                    egui::TextEdit::singleline(&mut self.params.probe_v4)
                                        .desired_width(340.0),
                                );
                                ui.end_row();

                                ui.label("IPv6 Probe (Optional):");
                                ui.add_enabled(
                                    !running,
                                    egui::TextEdit::singleline(&mut self.params.probe_v6)
                                        .desired_width(340.0),
                                );
                                ui.end_row();

                                ui.label("Server TLS 1.3 FP (Optional):");
                                ui.add_enabled(
                                    !running,
                                    egui::TextEdit::singleline(&mut self.params.server_fp)
                                        .desired_width(480.0),
                                );
                                ui.end_row();

                                ui.label("Local Peer ID:");
                                ui.add_enabled(
                                    !running,
                                    egui::TextEdit::singleline(&mut self.params.peer_id)
                                        .desired_width(240.0),
                                );
                                ui.end_row();

                                if self.params.mode == AppMode::Client {
                                    ui.label("Target Host Peer ID:");
                                    ui.add_enabled(
                                        !running,
                                        egui::TextEdit::singleline(&mut self.params.target_peer_id)
                                            .desired_width(240.0),
                                    );
                                    ui.end_row();
                                }

                                ui.label("Access Secret:");
                                ui.add_enabled(
                                    !running,
                                    egui::TextEdit::singleline(&mut self.params.secret)
                                        .password(true)
                                        .desired_width(240.0),
                                );
                                ui.end_row();

                                ui.label("Video Encoder:");
                                ui.horizontal(|ui| {
                                    ui.add_enabled_ui(!running, |ui| {
                                        ui.radio_value(
                                            &mut self.params.encoder_pref,
                                            VideoEncoderPreference::Auto,
                                            "Auto (HW H.264 -> JPEG)",
                                        );
                                        ui.radio_value(
                                            &mut self.params.encoder_pref,
                                            VideoEncoderPreference::AdaptiveJpeg,
                                            "Adaptive JPEG (Cross-OS)",
                                        );
                                    });
                                });
                                ui.end_row();

                                ui.label("Video Profile:");
                                ui.horizontal(|ui| {
                                    ui.add_enabled_ui(!running, |ui| {
                                        ui.add(
                                            egui::DragValue::new(&mut self.params.max_width)
                                                .range(640..=3840)
                                                .prefix("W: "),
                                        );
                                        ui.add(
                                            egui::DragValue::new(&mut self.params.max_height)
                                                .range(360..=2160)
                                                .prefix("H: "),
                                        );
                                        ui.add(
                                            egui::DragValue::new(&mut self.params.target_fps)
                                                .range(5..=60)
                                                .suffix(" FPS"),
                                        );
                                        ui.add(
                                            egui::DragValue::new(&mut self.params.bitrate_kbps)
                                                .range(500..=25000)
                                                .suffix(" kbps"),
                                        );
                                    });
                                });
                                ui.end_row();

                                ui.label("Real-Time Audio:");
                                ui.add_enabled(
                                    !running,
                                    egui::Checkbox::new(
                                        &mut self.params.audio_enabled,
                                        "Enable WASAPI System Audio (QUIC Datagram)",
                                    ),
                                );
                                ui.end_row();
                            });

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if !running {
                                let btn_text = match self.params.mode {
                                    AppMode::Client => "Connect to Remote Host",
                                    AppMode::Host => "Start Hosting Desktop",
                                };
                                if ui.button(egui::RichText::new(btn_text).size(16.0)).clicked() {
                                    start_clicked = true;
                                }
                            } else if ui
                                .button(
                                    egui::RichText::new("Stop Session")
                                        .size(16.0)
                                        .color(egui::Color32::from_rgb(255, 110, 110)),
                                )
                                .clicked()
                            {
                                stop_clicked = true;
                            }
                        });

                        ui.add_space(12.0);
                        ui.separator();
                        ui.label(format!("Security : {tls_str}"));
                        ui.label(format!("Path     : {path_str}"));
                        ui.label(format!(
                            "Stream   : {codec_str} | {fps:.1} FPS | {mbps:.2} Mbps | RTT: {}",
                            rtt_ms
                                .map(|m| format!("{m:.1} ms"))
                                .unwrap_or_else(|| "--".into())
                        ));

                        ui.add_space(8.0);
                        ui.label("Event Log:");
                        egui::ScrollArea::vertical()
                            .max_height(180.0)
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                let logs = self.shared.logs.lock();
                                for line in logs.iter() {
                                    ui.monospace(line);
                                }
                            });
                    });
            }
        });

        gpu.egui_state
            .handle_platform_output(&gpu.window, full_output.platform_output);

        let tris = gpu
            .egui_ctx
            .tessellate(full_output.shapes, full_output.pixels_per_point);
        for (id, image_delta) in &full_output.textures_delta.set {
            gpu.egui_renderer
                .update_texture(&gpu.device, &gpu.queue, *id, image_delta);
        }

        let screen_desc = egui_wgpu::ScreenDescriptor {
            size_in_pixels: [gpu.surface_config.width, gpu.surface_config.height],
            pixels_per_point: full_output.pixels_per_point,
        };

        let frame = match gpu.surface.get_current_texture() {
            Ok(f) => f,
            Err(wgpu::SurfaceError::Lost | wgpu::SurfaceError::Outdated) => {
                gpu.surface.configure(&gpu.device, &gpu.surface_config);
                return;
            }
            Err(_) => return,
        };
        let view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());

        let mut encoder = gpu
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("p2p-desktop-encoder"),
            });

        gpu.egui_renderer.update_buffers(
            &gpu.device,
            &gpu.queue,
            &mut encoder,
            &tris,
            &screen_desc,
        );

        // Pass 1: Clear swapchain & draw native wgpu remote desktop video texture
        {
            let mut video_pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("p2p-desktop-video-pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color {
                            r: 0.05,
                            g: 0.06,
                            b: 0.09,
                            a: 1.0,
                        }),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
            });
            if connected && self.params.mode == AppMode::Client && gpu.video_renderer.has_frame() {
                gpu.video_renderer.render(&mut video_pass);
            }
        }

        // Pass 2: Composite egui-wgpu HUD / Launcher overlay on top
        {
            let mut ui_pass = encoder
                .begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("p2p-desktop-ui-pass"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &view,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Load,
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    depth_stencil_attachment: None,
                    timestamp_writes: None,
                    occlusion_query_set: None,
                })
                .forget_lifetime();
            gpu.egui_renderer.render(&mut ui_pass, &tris, &screen_desc);
        }

        gpu.queue.submit(Some(encoder.finish()));
        frame.present();

        for id in &full_output.textures_delta.free {
            gpu.egui_renderer.free_texture(id);
        }

        // Apply deferred UI actions outside GPU borrow
        if start_clicked {
            self.start_session();
        }
        if stop_clicked {
            self.stop_session();
        }
        if req_kf {
            if let Some(ref w) = self.worker {
                let _ = w.cmd_tx.send(UiToWorkerCmd::RequestKeyframe);
            }
        }
        if let Some(aud) = toggle_audio {
            if let Some(ref w) = self.worker {
                let _ = w.cmd_tx.send(UiToWorkerCmd::SetAudioEnabled(aud));
            }
        }
    }
}

impl ApplicationHandler for DesktopApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.gpu.is_some() {
            return;
        }
        let attrs = Window::default_attributes()
            .with_title("P2Premote — TLS 1.3 QUIC Remote Desktop (wgpu)")
            .with_inner_size(LogicalSize::new(1280.0, 780.0));
        let window = Arc::new(event_loop.create_window(attrs).expect("create window"));

        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor::default());
        let surface = instance
            .create_surface(Arc::clone(&window))
            .expect("create wgpu surface");
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            compatible_surface: Some(&surface),
            force_fallback_adapter: false,
        }))
        .expect("find compatible wgpu adapter");

        let (device, queue) = pollster::block_on(adapter.request_device(
            &wgpu::DeviceDescriptor {
                label: Some("p2p-desktop-device"),
                ..Default::default()
            },
            None,
        ))
        .expect("create wgpu device");

        let caps = surface.get_capabilities(&adapter);
        let format = caps
            .formats
            .iter()
            .copied()
            .find(|f| f.is_srgb())
            .unwrap_or(caps.formats[0]);
        let size = window.inner_size();
        let surface_config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format,
            width: size.width.max(1),
            height: size.height.max(1),
            present_mode: wgpu::PresentMode::AutoVsync,
            alpha_mode: caps.alpha_modes[0],
            view_formats: vec![],
            desired_maximum_frame_latency: 1,
        };
        surface.configure(&device, &surface_config);

        let video_renderer = WgpuVideoRenderer::new(&device, &queue, format);
        let egui_ctx = egui::Context::default();
        let egui_state = egui_winit::State::new(
            egui_ctx.clone(),
            egui::ViewportId::ROOT,
            &*window,
            Some(window.scale_factor() as f32),
            None,
            None,
        );
        let egui_renderer = egui_wgpu::Renderer::new(&device, format, None, 1, false);

        self.gpu = Some(GpuState {
            window,
            surface,
            device,
            queue,
            surface_config,
            video_renderer,
            egui_ctx,
            egui_state,
            egui_renderer,
            last_frame_gen: 0,
            last_viewport: VideoViewportRect {
                x: 0.0,
                y: 0.0,
                w: 1.0,
                h: 1.0,
            },
        });

        if self.auto_start {
            self.start_session();
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        let egui_consumed = if let Some(gpu) = self.gpu.as_mut() {
            gpu.egui_state.on_window_event(&gpu.window, &event).consumed
        } else {
            false
        };

        match event {
            WindowEvent::CloseRequested => {
                self.stop_session();
                event_loop.exit();
            }
            WindowEvent::Resized(new_size) => {
                if let Some(gpu) = self.gpu.as_mut() {
                    if new_size.width > 0 && new_size.height > 0 {
                        gpu.surface_config.width = new_size.width;
                        gpu.surface_config.height = new_size.height;
                        gpu.surface.configure(&gpu.device, &gpu.surface_config);
                    }
                }
            }
            WindowEvent::CursorMoved { position, .. } => {
                self.cursor_phys = (position.x as f32, position.y as f32);
                if !egui_consumed && self.is_controlling_remote() {
                    if let (Some(gpu), Some(w)) = (&self.gpu, &self.worker) {
                        if let Some((nx, ny)) =
                            gpu.last_viewport.map_to_normalized(self.cursor_phys.0, self.cursor_phys.1)
                        {
                            let _ = w.cmd_tx.send(UiToWorkerCmd::MouseMove {
                                x_norm: nx,
                                y_norm: ny,
                            });
                        }
                    }
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                if !egui_consumed && self.is_controlling_remote() {
                    let mapped = match button {
                        WinitMouseButton::Left => Some(MouseButton::Left),
                        WinitMouseButton::Right => Some(MouseButton::Right),
                        WinitMouseButton::Middle => Some(MouseButton::Middle),
                        WinitMouseButton::Back => Some(MouseButton::Back),
                        WinitMouseButton::Forward => Some(MouseButton::Forward),
                        _ => None,
                    };
                    if let (Some(btn), Some(gpu), Some(w)) = (mapped, &self.gpu, &self.worker) {
                        if let Some((nx, ny)) =
                            gpu.last_viewport.map_to_normalized(self.cursor_phys.0, self.cursor_phys.1)
                        {
                            let seq = self.input_seq.fetch_add(1, Ordering::Relaxed);
                            let _ = w.cmd_tx.send(UiToWorkerCmd::Input(
                                ReliableInputEvent::MouseButton {
                                    seq,
                                    button: btn,
                                    pressed: state == ElementState::Pressed,
                                    display_id: 0,
                                    x_norm: nx,
                                    y_norm: ny,
                                },
                            ));
                        }
                    }
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                if !egui_consumed && self.is_controlling_remote() {
                    let (dx, dy) = match delta {
                        MouseScrollDelta::LineDelta(x, y) => {
                            ((x * 120.0).round() as i16, (y * 120.0).round() as i16)
                        }
                        MouseScrollDelta::PixelDelta(p) => {
                            (p.x.round() as i16, p.y.round() as i16)
                        }
                    };
                    if let Some(ref w) = self.worker {
                        let seq = self.input_seq.fetch_add(1, Ordering::Relaxed);
                        let _ = w.cmd_tx.send(UiToWorkerCmd::Input(
                            ReliableInputEvent::MouseWheel { seq, dx, dy },
                        ));
                    }
                }
            }
            WindowEvent::KeyboardInput { event, .. } => {
                if !egui_consumed && self.is_controlling_remote() {
                    if let Some((scancode, keycode)) = map_physical_key(event.physical_key) {
                        if let Some(ref w) = self.worker {
                            let seq = self.input_seq.fetch_add(1, Ordering::Relaxed);
                            let _ = w.cmd_tx.send(UiToWorkerCmd::Input(
                                ReliableInputEvent::Key {
                                    seq,
                                    scancode,
                                    keycode,
                                    pressed: event.state == ElementState::Pressed,
                                    modifiers: 0,
                                },
                            ));
                        }
                    }
                }
            }
            WindowEvent::DroppedFile(path) => {
                if self.is_controlling_remote() {
                    if let Some(ref w) = self.worker {
                        let _ = w.cmd_tx.send(UiToWorkerCmd::SendFile(path));
                    }
                }
            }
            WindowEvent::RedrawRequested => {
                self.render_frame();
            }
            _ => {}
        }
    }

    fn about_to_wait(&mut self, _event_loop: &ActiveEventLoop) {
        if let Some(gpu) = &self.gpu {
            gpu.window.request_redraw();
        }
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let mut params = SessionParams::default();
    if args.mode.eq_ignore_ascii_case("host") {
        params.mode = AppMode::Host;
    }
    if let Some(s) = args.signal {
        params.signal_addr = s;
    }
    if let Some(p) = args.probe_v4 {
        params.probe_v4 = p;
    }
    if let Some(p6) = args.probe_v6 {
        params.probe_v6 = p6;
    }
    if let Some(fp) = args.server_fp {
        params.server_fp = fp;
    }
    if let Some(id) = args.peer_id {
        params.peer_id = id;
    }
    if let Some(t) = args.target {
        params.target_peer_id = t;
    }
    if let Some(sec) = args.secret {
        params.secret = sec;
    }
    if let Some(dir) = args.download_dir {
        params.download_dir = dir;
    }

    let event_loop = EventLoop::new()?;
    event_loop.set_control_flow(ControlFlow::Poll);
    let mut app = DesktopApp::new(params, args.auto_start);
    event_loop.run_app(&mut app)?;
    Ok(())
}
