use aether_proto::{InputEvent, MouseButtonKind};

/// Enables Per-Monitor V2 DPI awareness on Windows 10/11 so DXGI screen dimensions and
/// SendInput normalized mouse coordinates map 1:1 without DWM scaling distortion.
pub fn enable_per_monitor_dpi_awareness() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows::Win32::UI::HiDpi::{
            SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        };
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

pub struct InputInjector {
    _private: (),
}

impl InputInjector {
    pub fn new() -> anyhow::Result<Self> {
        enable_per_monitor_dpi_awareness();
        Ok(Self { _private: () })
    }

    pub fn inject(&mut self, event: &InputEvent) -> anyhow::Result<()> {
        #[cfg(target_os = "windows")]
        {
            win_imp::inject_win32(event)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = event;
            Ok(())
        }
    }
}

#[cfg(target_os = "windows")]
mod win_imp {
    use aether_proto::{InputEvent, MouseButtonKind};
    use std::mem::size_of;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
        KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL,
        MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
        MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
        MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, VIRTUAL_KEY,
    };

    const XBUTTON1_DATA: u32 = 0x0001;
    const XBUTTON2_DATA: u32 = 0x0002;

    pub fn inject_win32(event: &InputEvent) -> anyhow::Result<()> {
        let input = match *event {
            InputEvent::MouseMove { norm_x, norm_y } => INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: i32::from(norm_x),
                        dy: i32::from(norm_y),
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            InputEvent::MouseButton {
                button,
                pressed,
                norm_x,
                norm_y,
            } => {
                let (btn_flag, mouse_data) = match (button, pressed) {
                    (MouseButtonKind::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                    (MouseButtonKind::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                    (MouseButtonKind::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                    (MouseButtonKind::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                    (MouseButtonKind::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                    (MouseButtonKind::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                    (MouseButtonKind::Back, true) => (MOUSEEVENTF_XDOWN, XBUTTON1_DATA),
                    (MouseButtonKind::Back, false) => (MOUSEEVENTF_XUP, XBUTTON1_DATA),
                    (MouseButtonKind::Forward, true) => (MOUSEEVENTF_XDOWN, XBUTTON2_DATA),
                    (MouseButtonKind::Forward, false) => (MOUSEEVENTF_XUP, XBUTTON2_DATA),
                };

                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: i32::from(norm_x),
                            dy: i32::from(norm_y),
                            mouseData: mouse_data,
                            dwFlags: MOUSEEVENTF_MOVE
                                | MOUSEEVENTF_ABSOLUTE
                                | MOUSEEVENTF_VIRTUALDESK
                                | btn_flag,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }
            }
            InputEvent::MouseWheel { delta_x, delta_y } => {
                if delta_y != 0 {
                    send_single_input(&INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: i32::from(delta_y) as u32,
                                dwFlags: MOUSEEVENTF_WHEEL,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    })?;
                }
                if delta_x != 0 {
                    send_single_input(&INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: i32::from(delta_x) as u32,
                                dwFlags: MOUSEEVENTF_HWHEEL,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    })?;
                }
                return Ok(());
            }
            InputEvent::KeyScanCode {
                scan_code,
                extended,
                pressed,
            } => {
                let mut flags = KEYEVENTF_SCANCODE;
                if extended {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                if !pressed {
                    flags |= KEYEVENTF_KEYUP;
                }
                INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: VIRTUAL_KEY(0),
                            wScan: scan_code,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }
            }
        };

        send_single_input(&input)
    }

    fn send_single_input(input: &INPUT) -> anyhow::Result<()> {
        unsafe {
            let sent = SendInput(std::slice::from_ref(input), size_of::<INPUT>() as i32);
            if sent == 0 {
                anyhow::bail!("Win32 SendInput returned 0 (blocked by UIPI or inactive desktop)");
            }
        }
        Ok(())
    }
}
