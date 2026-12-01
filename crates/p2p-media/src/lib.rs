pub mod audio;
pub mod capture;
pub mod clipboard;
pub mod input;
pub mod video_codec;

pub use audio::{AudioCapturer, AudioPlayer, CapturedAudioPacket};
pub use capture::{CapturedFrame, HighResTimerGuard, ScreenCapturer};
pub use clipboard::SystemClipboard;
pub use input::SystemInputInjector;
pub use video_codec::{
    AutoVideoDecoder, AutoVideoEncoder, DecodedVideoFrame, EncodedVideoPacket,
    VideoEncoderPreference,
};
