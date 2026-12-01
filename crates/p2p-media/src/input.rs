use anyhow::Result;
use p2p_core::MouseMoveEvent;
use p2p_proto::app::ReliableInputEvent;

/// System-level keyboard & mouse input injector (Host side).
/// On Windows: backed by native Win32 `SendInput`.
#[derive(Debug, Default)]
pub struct SystemInputInjector;

impl SystemInputInjector {
    pub fn new() -> Self {
        Self
    }

    pub fn inject_mouse_move(&self, ev: MouseMoveEvent) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            win_impl::inject_mouse_move(ev)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = ev;
            Ok(())
        }
    }

    pub fn inject_reliable_input(&self, ev: ReliableInputEvent) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            win_impl::inject_reliable_input(ev)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = ev;
            Ok(())
        }
    }
}

#[cfg(target_os = "windows")]
mod win_impl {
    use anyhow::Result;
    use p2p_core::MouseMoveEvent;
    use p2p_proto::app::{MouseButton, MouseMoveMode, ReliableInputEvent};
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_ABSOLUTE,
        MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
        MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
        MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP,
        MOUSEINPUT, VIRTUAL_KEY,
    };

    fn send_one(input: INPUT) -> Result<()> {
        unsafe {
            let _ = SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
        }
        Ok(())
    }

    pub fn inject_mouse_move(ev: MouseMoveEvent) -> Result<()> {
        let mi = match ev.mode {
            MouseMoveMode::AbsoluteNormalized => MOUSEINPUT {
                dx: ev.x.clamp(0, 65535),
                dy: ev.y.clamp(0, 65535),
                mouseData: 0,
                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                time: 0,
                dwExtraInfo: 0,
            },
            MouseMoveMode::RelativeDelta => MOUSEINPUT {
                dx: ev.x,
                dy: ev.y,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_MOVE,
                time: 0,
                dwExtraInfo: 0,
            },
        };
        send_one(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 { mi },
        })
    }

    pub fn inject_reliable_input(ev: ReliableInputEvent) -> Result<()> {
        match ev {
            ReliableInputEvent::MouseButton {
                button,
                pressed,
                x_norm,
                y_norm,
                ..
            } => {
                let (btn_flag, mouse_data) = match (button, pressed) {
                    (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0u32),
                    (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                    (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                    (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                    (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                    (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                    (MouseButton::Back, true) => (MOUSEEVENTF_XDOWN, 1),
                    (MouseButton::Back, false) => (MOUSEEVENTF_XUP, 1),
                    (MouseButton::Forward, true) => (MOUSEEVENTF_XDOWN, 2),
                    (MouseButton::Forward, false) => (MOUSEEVENTF_XUP, 2),
                };

                let mi = MOUSEINPUT {
                    dx: (x_norm as i32).clamp(0, 65535),
                    dy: (y_norm as i32).clamp(0, 65535),
                    mouseData: mouse_data,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | btn_flag,
                    time: 0,
                    dwExtraInfo: 0,
                };
                send_one(INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 { mi },
                })
            }
            ReliableInputEvent::MouseWheel { dx, dy, .. } => {
                if dy != 0 {
                    let mi = MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: (dy as i32) as u32,
                        dwFlags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    };
                    send_one(INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 { mi },
                    })?;
                }
                if dx != 0 {
                    let mi = MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: (dx as i32) as u32,
                        dwFlags: MOUSEEVENTF_HWHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    };
                    send_one(INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 { mi },
                    })?;
                }
                Ok(())
            }
            ReliableInputEvent::Key {
                scancode,
                keycode,
                pressed,
                ..
            } => {
                let mut flags = KEYBD_EVENT_FLAGS(0);
                let (w_vk, w_scan) = if scancode != 0 {
                    flags |= KEYEVENTF_SCANCODE;
                    if (scancode & 0xFF00) == 0xE000 {
                        flags |= KEYEVENTF_EXTENDEDKEY;
                    }
                    (VIRTUAL_KEY(0), (scancode & 0xFF) as u16)
                } else {
                    (VIRTUAL_KEY(keycode as u16), 0u16)
                };
                if !pressed {
                    flags |= KEYEVENTF_KEYUP;
                }
                let ki = KEYBDINPUT {
                    wVk: w_vk,
                    wScan: w_scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                };
                send_one(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 { ki },
                })
            }
        }
    }
}
