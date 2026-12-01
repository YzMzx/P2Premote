use anyhow::Result;
use bytes::Bytes;
use p2p_proto::app::AudioCodec;

/// Standard low-latency QUIC Datagram audio format:
/// 24 kHz mono PCM16, 20ms frame = 480 samples = 960 bytes (fits cleanly in 1200B QUIC MTU).
pub const WIRE_AUDIO_SAMPLE_RATE_HZ: u32 = 24_000;
pub const WIRE_AUDIO_SAMPLE_RATE_KHZ: u8 = 24;
pub const WIRE_AUDIO_CHANNELS: u8 = 1;
pub const WIRE_AUDIO_FRAME_SAMPLES: usize = 480; // 20ms @ 24kHz

#[derive(Debug, Clone)]
pub struct CapturedAudioPacket {
    pub codec: AudioCodec,
    pub channels: u8,
    pub sample_rate_khz: u8,
    pub payload: Bytes,
}

/// Real-time system audio loopback capturer (Host side).
/// On Windows: uses native WASAPI Loopback Capture on the default output device.
pub struct AudioCapturer {
    #[cfg(target_os = "windows")]
    inner: Option<win_audio::WasapiLoopback>,
}

impl AudioCapturer {
    pub fn new() -> Result<Self> {
        #[cfg(target_os = "windows")]
        {
            match win_audio::WasapiLoopback::new() {
                Ok(inner) => Ok(Self { inner: Some(inner) }),
                Err(err) => {
                    tracing::warn!(%err, "WASAPI loopback capture unavailable; audio capture disabled");
                    Ok(Self { inner: None })
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Ok(Self {})
        }
    }

    pub fn is_active(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            self.inner.is_some()
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    /// Drains ready 20ms PCM16 packets (960 bytes each) suitable for immediate QUIC Datagram send.
    pub fn poll_packets(&mut self) -> Vec<CapturedAudioPacket> {
        #[cfg(target_os = "windows")]
        {
            if let Some(ref mut cap) = self.inner {
                return cap.poll_packets();
            }
            Vec::new()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Vec::new()
        }
    }
}

/// Real-time audio playback renderer (Client side).
/// On Windows: uses native WASAPI shared-mode render client.
pub struct AudioPlayer {
    #[cfg(target_os = "windows")]
    inner: Option<win_audio::WasapiPlayer>,
}

impl AudioPlayer {
    pub fn new() -> Result<Self> {
        #[cfg(target_os = "windows")]
        {
            match win_audio::WasapiPlayer::new() {
                Ok(inner) => Ok(Self { inner: Some(inner) }),
                Err(err) => {
                    tracing::warn!(%err, "WASAPI audio playback unavailable; audio playback disabled");
                    Ok(Self { inner: None })
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Ok(Self {})
        }
    }

    pub fn play_pcm16(&mut self, sample_rate_khz: u8, channels: u8, pcm16_le: &[u8]) {
        #[cfg(target_os = "windows")]
        {
            if let Some(ref mut player) = self.inner {
                player.push_pcm16(sample_rate_khz as u32 * 1000, channels as u32, pcm16_le);
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (sample_rate_khz, channels, pcm16_le);
        }
    }
}

#[cfg(target_os = "windows")]
mod win_audio {
    use super::{
        CapturedAudioPacket, WIRE_AUDIO_CHANNELS, WIRE_AUDIO_FRAME_SAMPLES,
        WIRE_AUDIO_SAMPLE_RATE_HZ, WIRE_AUDIO_SAMPLE_RATE_KHZ,
    };
    use anyhow::Result;
    use bytes::Bytes;
    use p2p_proto::app::AudioCodec;
    use std::collections::VecDeque;
    use windows::Win32::Media::Audio::{
        eConsole, eRender, IAudioCaptureClient, IAudioClient, IAudioRenderClient,
        IMMDeviceEnumerator, MMDeviceEnumerator, AUDCLNT_BUFFERFLAGS_SILENT,
        AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, WAVEFORMATEX,
        WAVEFORMATEXTENSIBLE,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_ALL, COINIT_MULTITHREADED,
    };

    const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
    const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

    fn is_float_format(wf: &WAVEFORMATEX) -> bool {
        if wf.wFormatTag == WAVE_FORMAT_IEEE_FLOAT {
            return true;
        }
        if wf.wFormatTag == WAVE_FORMAT_EXTENSIBLE && wf.cbSize >= 22 {
            let ext = unsafe { &*(wf as *const WAVEFORMATEX as *const WAVEFORMATEXTENSIBLE) };
            // KSDATAFORMAT_SUBTYPE_IEEE_FLOAT starts with 0x00000003
            return ext.SubFormat.data1 == 3;
        }
        false
    }

    pub struct WasapiLoopback {
        _client: IAudioClient,
        capture: IAudioCaptureClient,
        src_rate: u32,
        src_channels: usize,
        src_is_float: bool,
        src_bits: u16,
        resample_pos: f64,
        mono_fifo: VecDeque<i16>,
    }

    impl WasapiLoopback {
        pub fn new() -> Result<Self> {
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                let enumerator: IMMDeviceEnumerator =
                    CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
                let device = enumerator.GetDefaultAudioEndpoint(eRender, eConsole)?;
                let client: IAudioClient = device.Activate(CLSCTX_ALL, None)?;
                let mix_ptr = client.GetMixFormat()?;
                let wf = *mix_ptr;
                let src_is_float = is_float_format(&wf);

                // 100ms buffer in 100ns units
                client.Initialize(
                    AUDCLNT_SHAREMODE_SHARED,
                    AUDCLNT_STREAMFLAGS_LOOPBACK,
                    1_000_000,
                    0,
                    mix_ptr,
                    None,
                )?;
                CoTaskMemFree(Some(mix_ptr as *const _));

                let capture: IAudioCaptureClient = client.GetService()?;
                client.Start()?;

                Ok(Self {
                    _client: client,
                    capture,
                    src_rate: wf.nSamplesPerSec.max(8000),
                    src_channels: (wf.nChannels as usize).max(1),
                    src_is_float,
                    src_bits: wf.wBitsPerSample,
                    resample_pos: 0.0,
                    mono_fifo: VecDeque::with_capacity(4096),
                })
            }
        }

        pub fn poll_packets(&mut self) -> Vec<CapturedAudioPacket> {
            let mut out_packets = Vec::new();
            unsafe {
                loop {
                    let Ok(pkt_len) = self.capture.GetNextPacketSize() else {
                        break;
                    };
                    if pkt_len == 0 {
                        break;
                    }
                    let mut data_ptr: *mut u8 = std::ptr::null_mut();
                    let mut num_frames = 0u32;
                    let mut flags = 0u32;
                    if self
                        .capture
                        .GetBuffer(&mut data_ptr, &mut num_frames, &mut flags, None, None)
                        .is_err()
                    {
                        break;
                    }

                    let silent = (flags & (AUDCLNT_BUFFERFLAGS_SILENT.0 as u32)) != 0 || data_ptr.is_null();
                    let frames = num_frames as usize;
                    let mut mono_src = Vec::with_capacity(frames);

                    if silent {
                        mono_src.resize(frames, 0.0f32);
                    } else if self.src_is_float && self.src_bits == 32 {
                        let samples = std::slice::from_raw_parts(
                            data_ptr as *const f32,
                            frames * self.src_channels,
                        );
                        for chs in samples.chunks_exact(self.src_channels) {
                            let sum: f32 = chs.iter().copied().sum();
                            mono_src.push((sum / self.src_channels as f32).clamp(-1.0, 1.0));
                        }
                    } else if self.src_bits == 16 {
                        let samples = std::slice::from_raw_parts(
                            data_ptr as *const i16,
                            frames * self.src_channels,
                        );
                        for chs in samples.chunks_exact(self.src_channels) {
                            let sum: f32 = chs.iter().map(|&s| s as f32 / 32768.0).sum();
                            mono_src.push((sum / self.src_channels as f32).clamp(-1.0, 1.0));
                        }
                    } else {
                        mono_src.resize(frames, 0.0f32);
                    }

                    let _ = self.capture.ReleaseBuffer(num_frames);

                    // Downsample mono_src from src_rate -> 24 kHz
                    let step = self.src_rate as f64 / WIRE_AUDIO_SAMPLE_RATE_HZ as f64;
                    while (self.resample_pos as usize) < mono_src.len() {
                        let idx = self.resample_pos as usize;
                        let s = mono_src[idx];
                        let q = (s * 32767.0).clamp(-32768.0, 32767.0) as i16;
                        self.mono_fifo.push_back(q);
                        self.resample_pos += step;
                    }
                    self.resample_pos -= mono_src.len() as f64;
                    if self.resample_pos < 0.0 {
                        self.resample_pos = 0.0;
                    }
                }
            }

            while self.mono_fifo.len() >= WIRE_AUDIO_FRAME_SAMPLES {
                let mut pcm = Vec::with_capacity(WIRE_AUDIO_FRAME_SAMPLES * 2);
                for _ in 0..WIRE_AUDIO_FRAME_SAMPLES {
                    let s = self.mono_fifo.pop_front().unwrap();
                    pcm.extend_from_slice(&s.to_le_bytes());
                }
                out_packets.push(CapturedAudioPacket {
                    codec: AudioCodec::Pcm16,
                    channels: WIRE_AUDIO_CHANNELS,
                    sample_rate_khz: WIRE_AUDIO_SAMPLE_RATE_KHZ,
                    payload: Bytes::from(pcm),
                });
            }

            out_packets
        }
    }

    pub struct WasapiPlayer {
        client: IAudioClient,
        render: IAudioRenderClient,
        dst_rate: u32,
        dst_channels: usize,
        dst_is_float: bool,
        dst_bits: u16,
        buffer_frames: u32,
    }

    impl WasapiPlayer {
        pub fn new() -> Result<Self> {
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                let enumerator: IMMDeviceEnumerator =
                    CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
                let device = enumerator.GetDefaultAudioEndpoint(eRender, eConsole)?;
                let client: IAudioClient = device.Activate(CLSCTX_ALL, None)?;
                let mix_ptr = client.GetMixFormat()?;
                let wf = *mix_ptr;
                let dst_is_float = is_float_format(&wf);

                client.Initialize(
                    AUDCLNT_SHAREMODE_SHARED,
                    0,
                    1_200_000, // 120ms render buffer
                    0,
                    mix_ptr,
                    None,
                )?;
                CoTaskMemFree(Some(mix_ptr as *const _));

                let buffer_frames = client.GetBufferSize()?;
                let render: IAudioRenderClient = client.GetService()?;
                client.Start()?;

                Ok(Self {
                    client,
                    render,
                    dst_rate: wf.nSamplesPerSec.max(8000),
                    dst_channels: (wf.nChannels as usize).max(1),
                    dst_is_float,
                    dst_bits: wf.wBitsPerSample,
                    buffer_frames,
                })
            }
        }

        pub fn push_pcm16(&mut self, src_rate: u32, src_channels: u32, pcm16_le: &[u8]) {
            let src_ch = (src_channels as usize).max(1);
            let src_frames = pcm16_le.len() / (2 * src_ch);
            if src_frames == 0 {
                return;
            }
            let ratio = self.dst_rate as f64 / src_rate.max(8000) as f64;
            let dst_frames = ((src_frames as f64 * ratio).round() as u32).max(1);

            unsafe {
                let Ok(padding) = self.client.GetCurrentPadding() else {
                    return;
                };
                let avail = self.buffer_frames.saturating_sub(padding);
                let to_write = dst_frames.min(avail);
                if to_write == 0 {
                    return;
                }
                let Ok(ptr) = self.render.GetBuffer(to_write) else {
                    return;
                };

                if self.dst_is_float && self.dst_bits == 32 {
                    let out = std::slice::from_raw_parts_mut(
                        ptr as *mut f32,
                        (to_write as usize) * self.dst_channels,
                    );
                    for i in 0..(to_write as usize) {
                        let si = ((i as f64 / ratio) as usize).min(src_frames - 1);
                        let off = si * src_ch * 2;
                        let sample =
                            i16::from_le_bytes([pcm16_le[off], pcm16_le[off + 1]]) as f32 / 32768.0;
                        for c in 0..self.dst_channels {
                            out[i * self.dst_channels + c] = sample;
                        }
                    }
                } else if self.dst_bits == 16 {
                    let out = std::slice::from_raw_parts_mut(
                        ptr as *mut i16,
                        (to_write as usize) * self.dst_channels,
                    );
                    for i in 0..(to_write as usize) {
                        let si = ((i as f64 / ratio) as usize).min(src_frames - 1);
                        let off = si * src_ch * 2;
                        let sample = i16::from_le_bytes([pcm16_le[off], pcm16_le[off + 1]]);
                        for c in 0..self.dst_channels {
                            out[i * self.dst_channels + c] = sample;
                        }
                    }
                }

                let _ = self.render.ReleaseBuffer(to_write, 0);
            }
        }
    }
}
