use anyhow::Result;
use p2p_proto::app::{ClipboardMime, ClipboardSyncMsg};
use sha2::{Digest, Sha256};

/// System clipboard reader/writer with change detection & SHA-256 anti-echo-loop guard.
pub struct SystemClipboard {
    last_seq: u32,
    last_sha256: Option<[u8; 32]>,
    next_rev: u64,
}

impl Default for SystemClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClipboard {
    pub fn new() -> Self {
        Self {
            last_seq: current_seq(),
            last_sha256: None,
            next_rev: 1,
        }
    }

    /// Polls local OS clipboard; returns `Some(ClipboardSyncMsg)` only when local user copied new text.
    pub fn poll_local_change(&mut self) -> Option<ClipboardSyncMsg> {
        let seq = current_seq();
        if seq == self.last_seq {
            return None;
        }
        self.last_seq = seq;

        let text = read_clipboard_text().ok()??;
        let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
        if self.last_sha256 == Some(digest) {
            return None;
        }
        self.last_sha256 = Some(digest);
        let rev = self.next_rev;
        self.next_rev += 1;
        Some(ClipboardSyncMsg::new(rev, ClipboardMime::TextUtf8, text))
    }

    /// Applies an incoming remote clipboard message into the local OS clipboard without triggering an echo loop.
    pub fn apply_remote(&mut self, msg: &ClipboardSyncMsg) -> Result<()> {
        if msg.mime != ClipboardMime::TextUtf8 {
            return Ok(());
        }
        let digest: [u8; 32] = Sha256::digest(&msg.data).into();
        if self.last_sha256 == Some(digest) {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&msg.data);
        write_clipboard_text(&text)?;
        self.last_sha256 = Some(digest);
        self.last_seq = current_seq();
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn current_seq() -> u32 {
    unsafe { windows::Win32::System::DataExchange::GetClipboardSequenceNumber() }
}

#[cfg(not(target_os = "windows"))]
fn current_seq() -> u32 {
    0
}

#[cfg(target_os = "windows")]
fn read_clipboard_text() -> Result<Option<String>> {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    use windows::Win32::System::Memory::{GlobalLock, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;

    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() {
            return Ok(None);
        }
        if OpenClipboard(None).is_err() {
            return Ok(None);
        }
        let out = (|| -> Result<Option<String>> {
            let handle = GetClipboardData(CF_UNICODETEXT)?;
            let hglobal = HGLOBAL(handle.0);
            let ptr = GlobalLock(hglobal) as *const u16;
            if ptr.is_null() {
                return Ok(None);
            }
            let mut len = 0usize;
            while *ptr.add(len) != 0 && len < 4 * 1024 * 1024 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(hglobal);
            Ok(Some(text))
        })();
        let _ = CloseClipboard();
        out
    }
}

#[cfg(not(target_os = "windows"))]
fn read_clipboard_text() -> Result<Option<String>> {
    Ok(None)
}

#[cfg(target_os = "windows")]
fn write_clipboard_text(text: &str) -> Result<()> {
    use anyhow::anyhow;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

    const CF_UNICODETEXT: u32 = 13;

    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    let byte_len = wide.len() * 2;

    unsafe {
        OpenClipboard(None)?;
        let res = (|| -> Result<()> {
            EmptyClipboard()?;
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len)?;
            let ptr = GlobalLock(hmem) as *mut u16;
            if ptr.is_null() {
                return Err(anyhow!("GlobalLock failed"));
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            let _ = GlobalUnlock(hmem);
            SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0))?;
            Ok(())
        })();
        let _ = CloseClipboard();
        res
    }
}

#[cfg(not(target_os = "windows"))]
fn write_clipboard_text(_text: &str) -> Result<()> {
    Ok(())
}
