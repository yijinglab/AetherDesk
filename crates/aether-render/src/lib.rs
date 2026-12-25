pub mod gpu_zero_copy;
pub mod overlay;
pub mod overlay_types;
pub mod terminal_extras;
pub mod terminal_fonts;
pub mod terminal_win;
#[cfg(target_os = "windows")]
mod win_d3d11;
pub use overlay::{SessionTabInfo, TerminalTabInfo};
pub use terminal_fonts::TerminalFontPrefs;
pub use terminal_win::{TerminalLaunchSpec, TerminalOutbound};

use aether_codec::{ChromaMode, ChromaSiting, DecodedYuvPlanes};
use aether_proto::{InputEvent, MouseButtonKind};
use anyhow::Context;
use bytemuck::{Pod, Zeroable};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::mpsc::UnboundedSender;
use wgpu::util::DeviceExt;
#[cfg(not(target_os = "windows"))]
use winit::window::CustomCursor;
use winit::{
    application::ApplicationHandler,
    dpi::{PhysicalPosition, PhysicalSize},
    event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent},
    event_loop::{ActiveEventLoop, EventLoop, EventLoopProxy},
    keyboard::{KeyCode, ModifiersState, PhysicalKey},
    window::{CursorIcon, Fullscreen, ResizeDirection, Window, WindowId},
};

#[cfg(target_os = "windows")]
mod win32_viewport {
    use std::{
        collections::HashMap,
        ffi::c_void,
        sync::{
            atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering},
            Arc, Mutex, OnceLock,
        },
    };
    use winit::{
        dpi::{PhysicalPosition, PhysicalSize},
        raw_window_handle::{HasWindowHandle, RawWindowHandle},
        window::Window,
    };

    const WM_SETCURSOR: u32 = 0x0020;
    const WM_COPYGLOBALDATA: u32 = 0x0049;
    const WM_COPYDATA: u32 = 0x004A;
    const WM_SETICON: u32 = 0x0080;
    const WM_NCDESTROY: u32 = 0x0082;
    const WM_NCCALCSIZE: u32 = 0x0083;
    const WM_NCACTIVATE: u32 = 0x0086;
    const WM_SYSCOMMAND: u32 = 0x0112;
    const WM_DROPFILES: u32 = 0x0233;
    const MSGFLT_ALLOW: u32 = 1;
    const HTCLIENT: i16 = 1;
    const SC_KEYMENU: usize = 0xF100;
    const ICON_SMALL: usize = 0;
    const ICON_BIG: usize = 1;
    const IMAGE_ICON: u32 = 1;
    const LR_DEFAULTSIZE: u32 = 0x0040;
    const LR_SHARED: u32 = 0x8000;
    const BI_BITFIELDS: u32 = 3;
    const DIB_RGB_COLORS: u32 = 0;
    const LCS_SRGB: u32 = 0x7352_4742;
    const VIEWPORT_SUBCLASS_ID: usize = 0xAE74_E101;
    const HKEY_CURRENT_USER: isize = (0x8000_0001u32 as i32) as isize;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const SPI_GETMOUSETRAILS: u32 = 0x005E;
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWCP_DONOTROUND: u32 = 1;
    const DWMWCP_ROUND: u32 = 2;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
    // Slate-300 (`#CBD5E1`) in Win32 COLORREF `0x00BBGGRR`
    const BORDER_COLOR_LIGHT: u32 = 0x00E1_D5CB;

    const CURSOR_MODE_NATIVE: u8 = 0;
    const CURSOR_MODE_HIDDEN: u8 = 1;
    const CURSOR_MODE_CUSTOM: u8 = 2;

    #[repr(C)]
    #[derive(Default)]
    struct WinPoint {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct NcCalcSizeParams {
        rgrc: [WinRect; 3],
        lppos: *mut c_void,
    }

    #[repr(C)]
    #[derive(Default)]
    struct WinMonitorInfo {
        cb_size: u32,
        rc_monitor: WinRect,
        rc_work: WinRect,
        dw_flags: u32,
    }

    #[repr(C)]
    struct DwmMargins {
        cx_left_width: i32,
        cx_right_width: i32,
        cy_top_height: i32,
        cy_bottom_height: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct WinCiexyz {
        ciexyz_x: i32,
        ciexyz_y: i32,
        ciexyz_z: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct WinCiexyzTriple {
        ciexyz_red: WinCiexyz,
        ciexyz_green: WinCiexyz,
        ciexyz_blue: WinCiexyz,
    }

    #[repr(C)]
    #[derive(Default)]
    struct BitmapV5Header {
        b_v5_size: u32,
        b_v5_width: i32,
        b_v5_height: i32,
        b_v5_planes: u16,
        b_v5_bit_count: u16,
        b_v5_compression: u32,
        b_v5_size_image: u32,
        b_v5_x_pels_per_meter: i32,
        b_v5_y_pels_per_meter: i32,
        b_v5_clr_used: u32,
        b_v5_clr_important: u32,
        b_v5_red_mask: u32,
        b_v5_green_mask: u32,
        b_v5_blue_mask: u32,
        b_v5_alpha_mask: u32,
        b_v5_cs_type: u32,
        b_v5_endpoints: WinCiexyzTriple,
        b_v5_gamma_red: u32,
        b_v5_gamma_green: u32,
        b_v5_gamma_blue: u32,
        b_v5_intent: u32,
        b_v5_profile_data: u32,
        b_v5_profile_size: u32,
        b_v5_reserved: u32,
    }

    const _: [(); 124] = [(); std::mem::size_of::<BitmapV5Header>()];

    #[repr(C)]
    struct WinIconInfo {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: isize,
        hbm_color: isize,
    }

    struct Win32CursorHandle(isize);

    impl Drop for Win32CursorHandle {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    let _ = DestroyIcon(self.0);
                }
            }
        }
    }

    #[derive(Clone)]
    pub struct Win32CustomCursor(Arc<Win32CursorHandle>);

    impl Win32CustomCursor {
        pub fn handle(&self) -> isize {
            self.0 .0
        }
    }

    struct Win32WindowCursorState {
        mode: AtomicU8,
        hcursor: AtomicIsize,
        fullscreen: AtomicBool,
        proxy: Option<super::ViewportProxy>,
    }

    static WINDOW_CURSORS: OnceLock<Mutex<HashMap<isize, Arc<Win32WindowCursorState>>>> =
        OnceLock::new();

    fn window_cursor_map() -> &'static Mutex<HashMap<isize, Arc<Win32WindowCursorState>>> {
        WINDOW_CURSORS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    type SubclassProc = unsafe extern "system" fn(
        hwnd: isize,
        u_msg: u32,
        w_param: usize,
        l_param: isize,
        u_id_subclass: usize,
        dw_ref_data: usize,
    ) -> isize;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetCursorPos(lp_point: *mut WinPoint) -> i32;
        fn ScreenToClient(h_wnd: isize, lp_point: *mut WinPoint) -> i32;
        fn GetClientRect(h_wnd: isize, lp_rect: *mut WinRect) -> i32;
        fn LoadImageW(
            h_inst: isize,
            name: *const u16,
            img_type: u32,
            cx: i32,
            cy: i32,
            fu_load: u32,
        ) -> isize;
        fn SendMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn GetDC(h_wnd: isize) -> isize;
        fn ReleaseDC(h_wnd: isize, h_dc: isize) -> i32;
        fn CreateIconIndirect(piconinfo: *const WinIconInfo) -> isize;
        fn DestroyIcon(h_icon: isize) -> i32;
        fn SetCursor(h_cursor: isize) -> isize;
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut c_void,
            f_win_ini: u32,
        ) -> i32;
        fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
        fn IsZoomed(h_wnd: isize) -> i32;
        fn MonitorFromWindow(hwnd: isize, dw_flags: u32) -> isize;
        fn GetMonitorInfoW(h_monitor: isize, lpmi: *mut WinMonitorInfo) -> i32;
        fn GetWindowRect(h_wnd: isize, lp_rect: *mut WinRect) -> i32;
        fn SetWindowPos(
            h_wnd: isize,
            h_wnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
        fn ChangeWindowMessageFilterEx(
            hwnd: isize,
            message: u32,
            action: u32,
            p_change_filter_struct: *mut c_void,
        ) -> i32;
        fn SetForegroundWindow(h_wnd: isize) -> i32;
        fn SetFocus(h_wnd: isize) -> isize;
        fn IsIconic(h_wnd: isize) -> i32;
        fn ShowWindow(h_wnd: isize, n_cmd_show: i32) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn RevokeDragDrop(hwnd: isize) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn DragAcceptFiles(h_wnd: isize, f_accept: i32);
        fn DragQueryFileW(h_drop: isize, i_file: u32, lpsz_file: *mut u16, cch: u32) -> u32;
        fn DragQueryPoint(h_drop: isize, ppt: *mut WinPoint) -> i32;
        fn DragFinish(h_drop: isize);
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmExtendFrameIntoClientArea(h_wnd: isize, p_mar_inset: *const DwmMargins) -> i32;
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            h_key: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: isize,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(h_key: isize) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateDIBSection(
            hdc: isize,
            pbmi: *const c_void,
            usage: u32,
            ppv_bits: *mut *mut u8,
            h_section: isize,
            offset: u32,
        ) -> isize;
        fn CreateBitmap(
            n_width: i32,
            n_height: i32,
            n_planes: u32,
            n_bit_count: u32,
            lp_bits: *const c_void,
        ) -> isize;
        fn DeleteObject(ho: isize) -> i32;
    }

    #[link(name = "imm32")]
    extern "system" {
        fn ImmAssociateContext(h_wnd: isize, h_imc: isize) -> isize;
    }

    #[link(name = "comctl32")]
    extern "system" {
        fn SetWindowSubclass(
            h_wnd: isize,
            pfn_subclass: SubclassProc,
            u_id_subclass: usize,
            dw_ref_data: usize,
        ) -> i32;
        fn RemoveWindowSubclass(
            h_wnd: isize,
            pfn_subclass: SubclassProc,
            u_id_subclass: usize,
        ) -> i32;
        fn DefSubclassProc(
            h_wnd: isize,
            u_msg: u32,
            w_param: usize,
            l_param: isize,
        ) -> isize;
    }

    unsafe extern "system" fn viewport_subclass_proc(
        hwnd: isize,
        u_msg: u32,
        w_param: usize,
        l_param: isize,
        _u_id_subclass: usize,
        dw_ref_data: usize,
    ) -> isize {
        if u_msg == WM_NCCALCSIZE && w_param != 0 && l_param != 0 {
            let is_fs = if dw_ref_data != 0 {
                let state = &*(dw_ref_data as *const Win32WindowCursorState);
                state.fullscreen.load(Ordering::Acquire)
            } else {
                false
            };
            // Remove the classic OS non-client titlebar and borders completely so our unified
            // 36px dark header bar fuses seamlessly with the window chrome. When maximized (and
            // not borderless fullscreen), clamp to the monitor's work area so the window never
            // covers the Windows taskbar or clips 8px around the outer edges.
            if IsZoomed(hwnd) != 0 && !is_fs {
                let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                if hmon != 0 {
                    let mut mi = WinMonitorInfo {
                        cb_size: std::mem::size_of::<WinMonitorInfo>() as u32,
                        ..Default::default()
                    };
                    if GetMonitorInfoW(hmon, &mut mi) != 0 {
                        let params = &mut *(l_param as *mut NcCalcSizeParams);
                        params.rgrc[0] = mi.rc_work;
                    }
                }
            }
            return 0;
        }
        if u_msg == WM_NCACTIVATE {
            // Keep DWM active/inactive shadow updates without letting DefWindowProcW repaint a
            // classic non-client caption over our custom top bar.
            return DefSubclassProc(hwnd, u_msg, w_param, -1);
        }
        if u_msg == aether_proto::WM_AETHER_FORCE_QUIT {
            if dw_ref_data != 0 {
                let state = &*(dw_ref_data as *const Win32WindowCursorState);
                if let Some(ref proxy) = state.proxy {
                    let _ = proxy.send_event(super::ViewportEvent::ForceDisconnectAndExit);
                }
            }
            return 0;
        }
        if u_msg == WM_DROPFILES && w_param != 0 {
            use std::os::windows::ffi::OsStringExt;
            let hdrop = w_param as isize;
            let mut pt = WinPoint::default();
            let _ = DragQueryPoint(hdrop, &mut pt);
            let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, std::ptr::null_mut(), 0);
            let mut paths = Vec::with_capacity((count as usize).min(256));
            let mut wide_buf: Vec<u16> = Vec::new();
            for idx in 0..count {
                let chars = DragQueryFileW(hdrop, idx, std::ptr::null_mut(), 0);
                if chars == 0 {
                    continue;
                }
                wide_buf.resize((chars + 1) as usize, 0);
                let written = DragQueryFileW(hdrop, idx, wide_buf.as_mut_ptr(), chars + 1);
                if written > 0 {
                    let os = std::ffi::OsString::from_wide(&wide_buf[..written as usize]);
                    paths.push(std::path::PathBuf::from(os));
                }
            }
            DragFinish(hdrop);
            if !paths.is_empty() && dw_ref_data != 0 {
                let state = &*(dw_ref_data as *const Win32WindowCursorState);
                if let Some(ref proxy) = state.proxy {
                    let _ = proxy.send_event(super::ViewportEvent::NativeFilesDropped {
                        paths,
                        client_pos: (f64::from(pt.x), f64::from(pt.y)),
                    });
                }
            }
            return 0;
        }
        if u_msg == WM_SYSCOMMAND && (w_param & 0xFFF0) == SC_KEYMENU {
            // Suppress bare Alt / F10 system-menu activation so Win32 never enters its modal
            // menu loop and swallows subsequent remote keyboard/mouse events.
            return 0;
        }
        if u_msg == WM_SETCURSOR && ((l_param & 0xFFFF) as i16) == HTCLIENT && dw_ref_data != 0 {
            let state = &*(dw_ref_data as *const Win32WindowCursorState);
            match state.mode.load(Ordering::Acquire) {
                CURSOR_MODE_HIDDEN => {
                    let _ = SetCursor(0);
                    return 1;
                }
                CURSOR_MODE_CUSTOM => {
                    let h = state.hcursor.load(Ordering::Acquire);
                    if h != 0 {
                        let _ = SetCursor(h);
                        return 1;
                    }
                }
                _ => {
                    // `CURSOR_MODE_NATIVE`: fall through to `DefSubclassProc` so `winit`'s native
                    // Win32 `WM_SETCURSOR` handler drives `CursorIcon` (`IDC_*`), preserving user
                    // custom cursor themes, Win11 Accessibility pointers, and third-party hooks.
                }
            }
        }
        if u_msg == WM_NCDESTROY {
            let _ = RemoveWindowSubclass(hwnd, viewport_subclass_proc, VIEWPORT_SUBCLASS_ID);
            if let Some(map) = WINDOW_CURSORS.get() {
                map.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&hwnd);
            }
            if dw_ref_data != 0 {
                let _ = Arc::from_raw(dw_ref_data as *const Win32WindowCursorState);
            }
        }
        DefSubclassProc(hwnd, u_msg, w_param, l_param)
    }

    pub(super) fn window_hwnd(window: &Window) -> Option<isize> {
        let handle = window.window_handle().ok()?;
        match handle.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
            _ => None,
        }
    }

    /// Creates a spec-compliant Win32 ARGB `HCURSOR` using a top-down 32-bpp `BITMAPV5HEADER`
    /// (`BI_BITFIELDS`, premultiplied BGRA) paired with an explicit `WORD`-aligned 1-bpp AND mask
    /// (`1` where `alpha < 8`, `0` where `alpha >= 8`). Works reliably even when the Viewer PC uses
    /// Windows 11 Accessibility "Custom" colored/inverted/scaled pointers or custom `.cur`/`.ani`
    /// themes, where `winit`'s default unaligned/unmasked `CreateIconIndirect` turns invisible.
    pub fn create_argb_cursor(
        rgba: &[u8],
        width: u16,
        height: u16,
        hotspot_x: u16,
        hotspot_y: u16,
    ) -> Option<Win32CustomCursor> {
        let w = usize::from(width);
        let h = usize::from(height);
        if w == 0 || h == 0 || w % 16 != 0 || rgba.len() != w.checked_mul(h)?.checked_mul(4)? {
            return None;
        }
        unsafe {
            let screen_dc = GetDC(0);
            if screen_dc == 0 {
                return None;
            }
            let bi = BitmapV5Header {
                b_v5_size: std::mem::size_of::<BitmapV5Header>() as u32,
                b_v5_width: w as i32,
                b_v5_height: -(h as i32), // top-down DIB
                b_v5_planes: 1,
                b_v5_bit_count: 32,
                b_v5_compression: BI_BITFIELDS,
                b_v5_size_image: (w * h * 4) as u32,
                b_v5_red_mask: 0x00FF_0000,
                b_v5_green_mask: 0x0000_FF00,
                b_v5_blue_mask: 0x0000_00FF,
                b_v5_alpha_mask: 0xFF00_0000,
                b_v5_cs_type: LCS_SRGB,
                ..Default::default()
            };

            let mut bits_ptr: *mut u8 = std::ptr::null_mut();
            let hbm_color = CreateDIBSection(
                screen_dc,
                (&bi as *const BitmapV5Header).cast::<c_void>(),
                DIB_RGB_COLORS,
                &mut bits_ptr,
                0,
                0,
            );
            let _ = ReleaseDC(0, screen_dc);
            if hbm_color == 0 || bits_ptr.is_null() {
                if hbm_color != 0 {
                    let _ = DeleteObject(hbm_color);
                }
                return None;
            }

            let dst = std::slice::from_raw_parts_mut(bits_ptr, w * h * 4);
            let row_bytes = ((w + 15) / 16) * 2;
            let mut mask_bits = vec![0xFFu8; row_bytes * h];
            for y in 0..h {
                for x in 0..w {
                    let idx = (y * w + x) * 4;
                    let r = u16::from(rgba[idx]);
                    let g = u16::from(rgba[idx + 1]);
                    let b = u16::from(rgba[idx + 2]);
                    let a = rgba[idx + 3];
                    let a16 = u16::from(a);
                    // Premultiplied BGRA (Microsoft KB318876 / Chromium IconUtil convention).
                    dst[idx] = ((b * a16 + 127) / 255) as u8;
                    dst[idx + 1] = ((g * a16 + 127) / 255) as u8;
                    dst[idx + 2] = ((r * a16 + 127) / 255) as u8;
                    dst[idx + 3] = a;
                    if a >= 8 {
                        mask_bits[y * row_bytes + (x / 8)] &= !(0x80u8 >> (x & 7));
                    }
                }
            }

            let hbm_mask = CreateBitmap(
                w as i32,
                h as i32,
                1,
                1,
                mask_bits.as_ptr().cast::<c_void>(),
            );
            if hbm_mask == 0 {
                let _ = DeleteObject(hbm_color);
                return None;
            }

            let ii = WinIconInfo {
                f_icon: 0, // FALSE -> cursor
                x_hotspot: u32::from(hotspot_x.min(width.saturating_sub(1))),
                y_hotspot: u32::from(hotspot_y.min(height.saturating_sub(1))),
                hbm_mask,
                hbm_color,
            };
            let hcur = CreateIconIndirect(&ii);
            let _ = DeleteObject(hbm_color);
            let _ = DeleteObject(hbm_mask);
            if hcur == 0 {
                None
            } else {
                Some(Win32CustomCursor(Arc::new(Win32CursorHandle(hcur))))
            }
        }
    }

    pub fn set_client_cursor_hidden(window: &Window) {
        if let Some(hwnd) = window_hwnd(window) {
            if let Some(st) = window_cursor_map()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&hwnd)
                .cloned()
            {
                st.hcursor.store(0, Ordering::Release);
                st.mode.store(CURSOR_MODE_HIDDEN, Ordering::Release);
            }
            if query_client_cursor_pos(window).is_some() {
                unsafe {
                    let _ = SetCursor(0);
                }
            }
        }
    }

    fn wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn reg_query_hkcu_dword(subkey: &str, value_name: &str) -> Option<u32> {
        let sub_w = wide_null(subkey);
        let val_w = wide_null(value_name);
        let mut hkey: isize = 0;
        if RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0
            || hkey == 0
        {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut data: u32 = 0;
        let mut data_len: u32 = std::mem::size_of::<u32>() as u32;
        let status = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut data_len,
        );
        let _ = RegCloseKey(hkey);
        if status == 0 && reg_type == REG_DWORD && data_len >= 4 {
            Some(data)
        } else {
            None
        }
    }

    unsafe fn reg_query_hkcu_string(subkey: &str, value_name: &str) -> Option<String> {
        let sub_w = wide_null(subkey);
        let val_w = wide_null(value_name);
        let mut hkey: isize = 0;
        if RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0
            || hkey == 0
        {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut byte_len: u32 = 0;
        let status = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut byte_len,
        );
        if status != 0
            || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
            || byte_len == 0
            || byte_len > 4096
        {
            let _ = RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u8; byte_len as usize];
        let status2 = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr(),
            &mut byte_len,
        );
        let _ = RegCloseKey(hkey);
        if status2 != 0 {
            return None;
        }
        let u16s: Vec<u16> = buf[..byte_len as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
        Some(String::from_utf16_lossy(&u16s[..end]).trim().to_string())
    }

    /// Detects whether the local Windows Viewer PC has a customized mouse pointer style active
    /// (Windows 10/11 Accessibility colored/inverted/enlarged pointers, custom `.cur`/`.ani`
    /// Control Panel cursor themes, pointer trails, or third-party cursor tools like CursorFX or
    /// YoloMouse). When `true`, dynamic `CreateIconIndirect` handles can vanish on WDDM/hooked
    /// compositors, so the Viewer stays strictly on native OS `CursorIcon` handles.
    pub fn viewer_uses_custom_cursor_style() -> bool {
        if let Ok(env_val) = std::env::var("AETHER_NATIVE_CURSOR") {
            let v = env_val.trim().to_ascii_lowercase();
            if matches!(v.as_str(), "1" | "true" | "yes") {
                return true;
            }
            if matches!(v.as_str(), "0" | "false" | "no") {
                return false;
            }
        }
        unsafe {
            // 1. Windows 10/11 Settings -> Accessibility -> Mouse pointer style / size
            if reg_query_hkcu_dword("Software\\Microsoft\\Accessibility", "CursorType")
                .is_some_and(|t| t > 0)
            {
                return true;
            }
            if reg_query_hkcu_dword("Software\\Microsoft\\Accessibility", "CursorSize")
                .is_some_and(|sz| sz > 1)
            {
                return true;
            }

            // 2. Control Panel -> Mouse -> Pointers custom scheme / `.cur` / `.ani` / base size
            if reg_query_hkcu_dword("Control Panel\\Cursors", "CursorBaseSize")
                .is_some_and(|sz| sz > 32)
            {
                return true;
            }
            if reg_query_hkcu_dword("Control Panel\\Cursors", "Scheme Source")
                .is_some_and(|src| src == 1)
            {
                return true;
            }
            if let Some(scheme) = reg_query_hkcu_string("Control Panel\\Cursors", "") {
                if !scheme.is_empty() {
                    let lower = scheme.to_ascii_lowercase();
                    let is_builtin_default = lower == "windows default"
                        || lower == "windows aero"
                        || scheme == "Windows 默认"
                        || scheme == "Windows 标准";
                    if !is_builtin_default {
                        return true;
                    }
                }
            }
            if let Some(arrow) = reg_query_hkcu_string("Control Panel\\Cursors", "Arrow") {
                if !arrow.is_empty() {
                    let fname = arrow
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(arrow.as_str())
                        .to_ascii_lowercase();
                    if fname != "aero_arrow.cur" {
                        return true;
                    }
                }
            }

            // 3. Pointer trails (`SPI_GETMOUSETRAILS > 1`)
            let mut trails: u32 = 0;
            if SystemParametersInfoW(
                SPI_GETMOUSETRAILS,
                0,
                (&mut trails as *mut u32).cast::<c_void>(),
                0,
            ) != 0
                && trails > 1
            {
                return true;
            }

            // 4. Third-party cursor overlay tools (CursorFX / YoloMouse)
            for cls in ["CursorFX", "YoloMouse", "StardockCursorFX"] {
                let w = wide_null(cls);
                if FindWindowW(w.as_ptr(), std::ptr::null()) != 0 {
                    return true;
                }
            }
            for dll in ["CursorFX.dll", "YoloMouse64.dll", "YoloMouse.dll"] {
                let w = wide_null(dll);
                if GetModuleHandleW(w.as_ptr()) != 0 {
                    return true;
                }
            }
        }
        false
    }

    pub fn set_client_cursor_native(window: &Window) {
        if let Some(hwnd) = window_hwnd(window) {
            if let Some(st) = window_cursor_map()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&hwnd)
                .cloned()
            {
                st.hcursor.store(0, Ordering::Release);
                st.mode.store(CURSOR_MODE_NATIVE, Ordering::Release);
            }
        }
    }

    pub fn set_client_cursor_custom(window: &Window, cursor: &Win32CustomCursor) {
        if let Some(hwnd) = window_hwnd(window) {
            let h = cursor.handle();
            if let Some(st) = window_cursor_map()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&hwnd)
                .cloned()
            {
                st.hcursor.store(h, Ordering::Release);
                st.mode.store(CURSOR_MODE_CUSTOM, Ordering::Release);
            }
            if query_client_cursor_pos(window).is_some() && h != 0 {
                unsafe {
                    let _ = SetCursor(h);
                }
            }
        }
    }

    pub fn set_window_fullscreen_state(window: &Window, fullscreen: bool) {
        if let Some(hwnd) = window_hwnd(window) {
            if let Some(st) = window_cursor_map()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&hwnd)
                .cloned()
            {
                st.fullscreen.store(fullscreen, Ordering::Release);
            }
            unsafe {
                let corner_pref: u32 = if fullscreen {
                    DWMWCP_DONOTROUND
                } else {
                    DWMWCP_ROUND
                };
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_WINDOW_CORNER_PREFERENCE,
                    (&corner_pref as *const u32).cast::<c_void>(),
                    std::mem::size_of::<u32>() as u32,
                );
                let border_col: u32 = if fullscreen {
                    DWMWA_COLOR_NONE
                } else {
                    BORDER_COLOR_LIGHT
                };
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_BORDER_COLOR,
                    (&border_col as *const u32).cast::<c_void>(),
                    std::mem::size_of::<u32>() as u32,
                );
            }
        }
    }

    /// Detaches local IMM32 IME composition, suppresses `SC_KEYMENU` modal freezes, installs the
    /// Win32 `WM_NCCALCSIZE` / `WM_NCACTIVATE` / `WM_SETCURSOR` subclass (fusing the 36px dark
    /// control bar directly into the window chrome while preserving Win10/11 Aero Snap, DWM
    /// rounded corners/shadow, and work-area maximize bounds), and applies the embedded AetherDesk
    /// application icon (resource ID 1) to `window`.
    pub fn harden_window_input(
        window: &Window,
        target_size: PhysicalSize<u32>,
        target_pos: Option<PhysicalPosition<i32>>,
        proxy: Option<super::ViewportProxy>,
    ) {
        if let Some(hwnd) = window_hwnd(window) {
            unsafe {
                let _ = ImmAssociateContext(hwnd, 0);
                // Replace `winit`'s OLE `IDropTarget` (which Windows UIPI blocks from medium-IL
                // File Explorer whenever `aether-desktop.exe` runs elevated as Administrator) with
                // UIPI-whitelisted Win32 `WM_DROPFILES` carrying exact drop coordinates & full batches.
                let _ = RevokeDragDrop(hwnd);
                DragAcceptFiles(hwnd, 1);
                for msg in [
                    WM_DROPFILES,
                    WM_COPYDATA,
                    WM_COPYGLOBALDATA,
                    aether_proto::WM_AETHER_FORCE_QUIT,
                ] {
                    let _ =
                        ChangeWindowMessageFilterEx(hwnd, msg, MSGFLT_ALLOW, std::ptr::null_mut());
                }
                let state = Arc::new(Win32WindowCursorState {
                    mode: AtomicU8::new(CURSOR_MODE_NATIVE),
                    hcursor: AtomicIsize::new(0),
                    fullscreen: AtomicBool::new(false),
                    proxy,
                });
                let raw_ref = Arc::into_raw(state.clone()) as usize;
                if SetWindowSubclass(hwnd, viewport_subclass_proc, VIEWPORT_SUBCLASS_ID, raw_ref)
                    != 0
                {
                    window_cursor_map()
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(hwnd, state);
                } else {
                    let _ = Arc::from_raw(raw_ref as *const Win32WindowCursorState);
                }
                let dark_on: u32 = 0;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_USE_IMMERSIVE_DARK_MODE,
                    (&dark_on as *const u32).cast::<c_void>(),
                    std::mem::size_of::<u32>() as u32,
                );
                let corner_pref: u32 = DWMWCP_ROUND;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_WINDOW_CORNER_PREFERENCE,
                    (&corner_pref as *const u32).cast::<c_void>(),
                    std::mem::size_of::<u32>() as u32,
                );
                let border_col: u32 = BORDER_COLOR_LIGHT;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_BORDER_COLOR,
                    (&border_col as *const u32).cast::<c_void>(),
                    std::mem::size_of::<u32>() as u32,
                );
                let margins = DwmMargins {
                    cx_left_width: 0,
                    cx_right_width: 0,
                    cy_top_height: 0,
                    cy_bottom_height: 1,
                };
                let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);

                let (wx, wy) = if let Some(pos) = target_pos {
                    (pos.x, pos.y)
                } else {
                    let mut rc = WinRect::default();
                    let _ = GetWindowRect(hwnd, &mut rc);
                    (rc.left, rc.top)
                };
                let _ = SetWindowPos(
                    hwnd,
                    0,
                    wx,
                    wy,
                    target_size.width.max(320) as i32,
                    target_size.height.max(220) as i32,
                    SWP_NOZORDER | SWP_FRAMECHANGED,
                );
                let _ = SetForegroundWindow(hwnd);
                let _ = SetFocus(hwnd);
                let hinst = GetModuleHandleW(std::ptr::null());
                if hinst != 0 {
                    let big = LoadImageW(
                        hinst,
                        1 as *const u16,
                        IMAGE_ICON,
                        0,
                        0,
                        LR_DEFAULTSIZE | LR_SHARED,
                    );
                    if big != 0 {
                        let _ = SendMessageW(hwnd, WM_SETICON, ICON_BIG, big);
                    }
                    let small = LoadImageW(
                        hinst,
                        1 as *const u16,
                        IMAGE_ICON,
                        16,
                        16,
                        LR_SHARED,
                    );
                    if small != 0 {
                        let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL, small);
                    }
                }
            }
        }
    }

    /// Queries the live OS cursor position strictly inside `window`'s client area.
    pub fn query_client_cursor_pos(window: &Window) -> Option<PhysicalPosition<f64>> {
        let hwnd = window_hwnd(window)?;
        unsafe {
            let mut pt = WinPoint::default();
            let mut rc = WinRect::default();
            if GetCursorPos(&mut pt) == 0
                || ScreenToClient(hwnd, &mut pt) == 0
                || GetClientRect(hwnd, &mut rc) == 0
            {
                return None;
            }
            if pt.x >= 0 && pt.y >= 0 && pt.x < rc.right && pt.y < rc.bottom {
                Some(PhysicalPosition::new(f64::from(pt.x), f64::from(pt.y)))
            } else {
                None
            }
        }
    }

    /// Queries the live OS client area dimensions in physical pixels.
    pub fn query_client_size(window: &Window) -> Option<PhysicalSize<u32>> {
        let hwnd = window_hwnd(window)?;
        unsafe {
            let mut rc = WinRect::default();
            if GetClientRect(hwnd, &mut rc) == 0 {
                return None;
            }
            let w = rc.right.saturating_sub(rc.left).max(0) as u32;
            let h = rc.bottom.saturating_sub(rc.top).max(0) as u32;
            if w > 0 && h > 0 {
                Some(PhysicalSize::new(w, h))
            } else {
                None
            }
        }
    }

    /// Restores (if minimized) and brings the shared viewport window to the foreground.
    pub fn bring_window_to_front(window: &Window) {
        const SW_RESTORE: i32 = 9;
        if let Some(hwnd) = window_hwnd(window) {
            unsafe {
                if IsIconic(hwnd) != 0 {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                }
                let _ = SetForegroundWindow(hwnd);
                let _ = SetFocus(hwnd);
            }
        }
    }
}

/// How the remote video picture is scaled and positioned inside the local viewport window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DisplayScaleMode {
    /// Preserve aspect ratio and fit inside the window (sharpened when downscaled, nearest at integer multiples).
    #[default]
    Fit,
    /// Show at exact 1:1 physical pixel size (`100%`), panning with the cursor when larger than the window.
    Original100,
    /// Show at `150%` magnification, panning with the cursor when larger than the window.
    Zoom150,
    /// Stretch to fill the entire viewport surface.
    Stretch,
}

impl DisplayScaleMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "fit" | "aspect" => Some(Self::Fit),
            "100" | "100%" | "1:1" | "original" | "1x" => Some(Self::Original100),
            "150" | "150%" | "1.5x" | "zoom" => Some(Self::Zoom150),
            "stretch" | "fill" => Some(Self::Stretch),
            _ => None,
        }
    }

    pub fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Original100,
            2 => Self::Zoom150,
            3 => Self::Stretch,
            _ => Self::Fit,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fit => "fit",
            Self::Original100 => "100%",
            Self::Zoom150 => "150%",
            Self::Stretch => "stretch",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Fit => "Fit",
            Self::Original100 => "100%",
            Self::Zoom150 => "150%",
            Self::Stretch => "Stretch",
        }
    }

    pub fn zh_label(self) -> &'static str {
        match self {
            Self::Fit => "适应",
            Self::Original100 => "100%",
            Self::Zoom150 => "150%",
            Self::Stretch => "拉伸",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Fit => Self::Original100,
            Self::Original100 => Self::Zoom150,
            Self::Zoom150 => Self::Stretch,
            Self::Stretch => Self::Fit,
        }
    }
}

/// Estimates the physical client dimensions `(win_w, win_h)` that `ViewportApp::initial_window_layout`
/// will create on the primary monitor, allowing `StreamResolution::Auto` to negotiate the target
/// resolution on frame #1 without a blind `1920x1080 -> 4K` startup resize jump.
pub fn estimate_initial_viewport_size(host_w: u32, host_h: u32) -> Option<(u32, u32)> {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "user32")]
        extern "system" {
            fn GetSystemMetrics(n_index: i32) -> i32;
            fn GetDpiForSystem() -> u32;
        }
        if host_w < 2 || host_h < 2 {
            return None;
        }
        let (mon_w, mon_h, dpi) =
            unsafe { (GetSystemMetrics(0), GetSystemMetrics(1), GetDpiForSystem()) };
        if mon_w <= 0 || mon_h <= 0 {
            return None;
        }
        let hw = f64::from(host_w);
        let hh = f64::from(host_h);
        let scale_factor = (f64::from(dpi.max(96)) / 96.0).max(1.0);
        let top_px = overlay::top_bar_height_px((scale_factor as f32).clamp(1.0, 2.25));
        let max_w = f64::from(mon_w) * 0.88;
        let max_h = (f64::from(mon_h) * 0.84 - f64::from(top_px)).max(180.0);
        let mut k = scale_factor.floor();
        while k > 1.0 && (hw * k > max_w || hh * k > max_h) {
            k -= 1.0;
        }
        let fit = if hw * k <= max_w && hh * k <= max_h {
            k
        } else {
            (max_w / hw).min(max_h / hh)
        };
        let win_w = (hw * fit).round().max(320.0).min(f64::from(mon_w)) as u32;
        let win_h = (hh * fit)
            .round()
            .max(180.0)
            .min(f64::from((mon_h as u32).saturating_sub(top_px).max(180))) as u32;
        Some((win_w, win_h))
    }
    #[cfg(target_os = "macos")]
    {
        #[allow(dead_code)]
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct CgPoint {
            x: f64,
            y: f64,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct CgSize {
            width: f64,
            height: f64,
        }
        #[allow(dead_code)]
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct CgRect {
            origin: CgPoint,
            size: CgSize,
        }
        #[link(name = "CoreGraphics", kind = "framework")]
        extern "C" {
            fn CGMainDisplayID() -> u32;
            fn CGDisplayBounds(display: u32) -> CgRect;
            fn CGDisplayCopyDisplayMode(display: u32) -> *mut std::ffi::c_void;
            fn CGDisplayModeGetPixelWidth(mode: *mut std::ffi::c_void) -> usize;
            fn CGDisplayModeGetPixelHeight(mode: *mut std::ffi::c_void) -> usize;
            fn CGDisplayModeRelease(mode: *mut std::ffi::c_void);
        }
        if host_w < 2 || host_h < 2 {
            return None;
        }
        let (mon_w, mon_h, scale_factor) = unsafe {
            let id = CGMainDisplayID();
            let b = CGDisplayBounds(id);
            let mode = CGDisplayCopyDisplayMode(id);
            let (pw, ph) = if !mode.is_null() {
                let w = CGDisplayModeGetPixelWidth(mode) as f64;
                let h = CGDisplayModeGetPixelHeight(mode) as f64;
                CGDisplayModeRelease(mode);
                (w, h)
            } else {
                (b.size.width, b.size.height)
            };
            let sf = if b.size.width >= 1.0 && pw >= b.size.width {
                (pw / b.size.width).clamp(1.0, 3.0)
            } else {
                1.0
            };
            (pw.round() as u32, ph.round() as u32, sf)
        };
        if mon_w == 0 || mon_h == 0 {
            return None;
        }
        let hw = f64::from(host_w);
        let hh = f64::from(host_h);
        let top_px = overlay::top_bar_height_px((scale_factor as f32).clamp(1.0, 2.25));
        let max_w = f64::from(mon_w) * 0.88;
        let max_h = (f64::from(mon_h) * 0.84 - f64::from(top_px)).max(180.0);
        let mut k = scale_factor.floor();
        while k > 1.0 && (hw * k > max_w || hh * k > max_h) {
            k -= 1.0;
        }
        let fit = if hw * k <= max_w && hh * k <= max_h {
            k
        } else {
            (max_w / hw).min(max_h / hh)
        };
        let win_w = (hw * fit).round().max(320.0).min(f64::from(mon_w)) as u32;
        let win_h = (hh * fit)
            .round()
            .max(180.0)
            .min(f64::from(mon_h.saturating_sub(top_px).max(180))) as u32;
        Some((win_w, win_h))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (host_w, host_h);
        None
    }
}

#[derive(Default)]
struct FrameSlotState {
    latest: Option<DecodedYuvPlanes>,
    /// When `latest` was handed over by the decoder thread.
    latest_pushed_at: Option<Instant>,
    recycle: Option<DecodedYuvPlanes>,
    /// True when `recycle` still contains an intact decoded picture (returned after GPU upload or
    /// superseded before decode reuse), allowing instant zero-copy display when switching tabs back
    /// to a static remote desktop.
    recycle_valid: bool,
    /// True while the viewport window is minimized (`0x0`), so frames recycle immediately instead
    /// of sitting unconsumed and poisoning `wait_ewma_us` or stalling `FrameAvailable` wakeups.
    minimized: bool,
    /// EWMA of decoder-handoff -> UI-thread pickup (event-loop wake-up latency).
    wait_ewma_us: u32,
    wait_samples: u32,
    /// EWMA of GPU plane upload + draw + `present()` on the UI thread.
    present_ewma_us: u32,
    present_samples: u32,
}

fn ewma_us(prev: u32, samples: &mut u32, elapsed: Duration) -> u32 {
    *samples = samples.saturating_add(1);
    if *samples <= 3 {
        return prev;
    }
    let sample = elapsed.as_micros().min(u128::from(u32::MAX)) as u32;
    if prev == 0 {
        sample
    } else {
        prev.saturating_mul(3).saturating_add(sample) / 4
    }
}

/// Lock-free-style single-slot queue that drops superseded frames so wgpu always renders the latest
/// decoded picture without accumulating UI-loop backlog (Moonlight/Sunshine pattern), while
/// recycling plane buffers back to the decoder thread to avoid multi-megabyte heap churn.
#[derive(Clone, Default)]
pub struct LatestFrameQueue(Arc<std::sync::Mutex<FrameSlotState>>);

impl std::fmt::Debug for LatestFrameQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LatestFrameQueue").finish()
    }
}

impl LatestFrameQueue {
    /// Marks whether the viewport window is currently minimized. While minimized, decoded frames
    /// recycle immediately without accumulating stale timestamps; on restore, `wait_ewma_us` resets.
    pub fn set_minimized(&self, minimized: bool) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if minimized {
            guard.minimized = true;
            if let Some(dropped) = guard.latest.take() {
                if guard.recycle.is_none() {
                    guard.recycle = Some(dropped);
                    guard.recycle_valid = true;
                }
            }
            guard.latest_pushed_at = None;
        } else if guard.minimized {
            guard.minimized = false;
            guard.latest_pushed_at = None;
            guard.wait_ewma_us = 0;
            guard.wait_samples = 0;
        }
    }

    /// Overwrites any pending unrendered frame and returns `true` when transitioning from
    /// empty -> occupied OR when an unconsumed slot has gone stale (`>= 32 ms`, self-healing
    /// against OS-coalesced/dropped `WM_PAINT` wakeups).
    pub fn push_latest(&self, frame: DecodedYuvPlanes) -> bool {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.minimized {
            if guard.recycle.is_none() {
                guard.recycle = Some(frame);
                guard.recycle_valid = true;
            }
            guard.latest_pushed_at = None;
            return false;
        }
        let was_empty = guard.latest.is_none();
        let stale_unconsumed = guard
            .latest_pushed_at
            .is_some_and(|t| t.elapsed() >= Duration::from_millis(32));
        if let Some(superseded) = guard.latest.replace(frame) {
            guard.recycle = Some(superseded);
            guard.recycle_valid = true;
        }
        guard.latest_pushed_at = Some(Instant::now());
        was_empty || stale_unconsumed
    }

    pub fn take_latest(&self) -> Option<DecodedYuvPlanes> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let frame = guard.latest.take()?;
        if let Some(pushed_at) = guard.latest_pushed_at.take() {
            let elapsed = pushed_at.elapsed();
            if elapsed <= Duration::from_millis(200) {
                let prev = guard.wait_ewma_us;
                guard.wait_ewma_us = ewma_us(prev, &mut guard.wait_samples, elapsed);
            }
        }
        Some(frame)
    }

    /// Takes the freshest pending frame, or falls back to the intact recycled snapshot of the most
    /// recently presented frame (zero extra allocation) when switching back to a static desktop tab.
    pub fn take_latest_or_snapshot(&self) -> Option<DecodedYuvPlanes> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(frame) = guard.latest.take() {
            guard.latest_pushed_at = None;
            return Some(frame);
        }
        if guard.recycle_valid {
            guard.recycle_valid = false;
            return guard.recycle.take();
        }
        None
    }

    /// Records how long uploading, drawing and presenting one frame took on the UI thread.
    pub fn record_present(&self, elapsed: Duration) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev = guard.present_ewma_us;
        guard.present_ewma_us = ewma_us(prev, &mut guard.present_samples, elapsed);
    }

    /// `(handoff_wait_us, present_us)` smoothed render-side timings for the HUD.
    pub fn render_timings_us(&self) -> (u32, u32) {
        let guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (guard.wait_ewma_us, guard.present_ewma_us)
    }

    /// Returns a rendered (or superseded) frame buffer to the decoder for zero-allocation reuse.
    pub fn recycle(&self, planes: DecodedYuvPlanes) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.recycle.is_none() {
            guard.recycle = Some(planes);
            guard.recycle_valid = true;
        }
    }

    pub fn take_recycle(&self) -> Option<DecodedYuvPlanes> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.recycle_valid = false;
        guard.recycle.take()
    }

    /// Drops both the queued frame and the recycled CPU plane buffer (e.g., on window minimize)
    /// so multi-megabyte 2K/4K YUV allocations return immediately to the OS.
    pub fn clear_cached_buffers(&self) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.latest = None;
        guard.recycle = None;
        guard.recycle_valid = false;
        guard.latest_pushed_at = None;
    }
}

/// Hints the OS memory manager to trim idle pages from the current process working set after
/// releasing large transient buffers (window minimize, idle decoder teardown).
pub fn trim_process_working_set() {
    #[cfg(target_os = "windows")]
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> isize;
            fn SetProcessWorkingSetSizeEx(
                h_process: isize,
                dw_minimum_working_set_size: usize,
                dw_maximum_working_set_size: usize,
                flags: u32,
            ) -> i32;
        }
        let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
    }
}

/// Interactive actions triggered inside the viewport window (hotkeys or floating capsule toolbar) for the network worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewportAction {
    CycleResolution,
    SetResolution(aether_codec::StreamResolution),
    ScaleChanged(DisplayScaleMode),
    SetFpsCap(u8),
    /// `0` = OfficeSharp, `1` = FluidMotion, `2` = YUV 4:4:4 lossless chroma
    SetDegradeMode(u8),
    CycleMonitor,
    SelectMonitor(u8),
    ToggleVirtualDisplay,
    RemoveVirtualDisplay,
    OpenRemoteTerminal {
        shell: Option<String>,
        cols: u16,
        rows: u16,
    },
    /// Queries the currently active Host for its supported native shell choices without spawning a PTY.
    ListRemoteTerminalShells,
    SetVddResolution {
        width: u32,
        height: u32,
    },
    MatchViewerVirtualDisplay {
        width: u32,
        height: u32,
        dpi_percent: u16,
    },
    SetVddDpi(u16),
    ToggleSwapCtrlCmd,
    ToggleAudioMute,
    ToggleClipboardSync,
    PullRemoteClipboardFiles,
    ToggleViewOnly,
    TogglePrivacyScreen,
    ToggleBlockLocalInput,
    ExportDiagnostics,
    SendCtrlAltDel,
    SendCombo(&'static str),
    ListRemoteDir(Option<String>),
    PullRemoteFile(String),
    PullRemoteDir(String),
    UploadLocalFile(PathBuf),
    WindowFocused,
    WindowBlurred,
    WindowMinimized(bool),
    /// Emitted whenever the full-window embedded remote terminal covers or uncovers the desktop
    /// canvas so the Viewer can pause desktop video streaming/decoding while working in terminal.
    TerminalOverlayActive(bool),
    RequestCursorShapeRefresh,
    SwitchSession(u64),
    CycleNextSession,
    DisconnectSession(u64),
    DisconnectCurrentSession,
    /// Internal multiplexer directive toggling foreground/background state on a hosted session.
    SetSessionActive(bool),
    Disconnect,
}

/// Atomic batch of files/folders dragged onto the Viewer window along with drop-point routing.
#[derive(Debug, Clone)]
pub struct DroppedFileBatch {
    pub paths: Vec<PathBuf>,
    /// Normalized `(0..=65535, 0..=65535)` position on the remote desktop where the files were
    /// dropped, used by the Host to focus & paste directly into the remote window under the drop point.
    pub remote_norm_pos: Option<(u16, u16)>,
    /// Non-empty when the user dropped files directly onto the open right-side File Transfer Drawer.
    pub target_drawer_dir: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ViewportEvent {
    FrameAvailable,
    PresentFrame(DecodedYuvPlanes),
    NativeFilesDropped {
        paths: Vec<PathBuf>,
        client_pos: (f64, f64),
    },
    UpdateCursorShape {
        shape_hash: [u8; 32],
        rgba: Vec<u8>,
        width: u16,
        height: u16,
        hotspot_x: u16,
        hotspot_y: u16,
    },
    SelectCursorShape {
        shape_hash: [u8; 32],
    },
    UpdateCursorPos {
        norm_x: u16,
        norm_y: u16,
        visible: bool,
    },
    /// Updates the active Host desktop pixel dimensions after switching monitors or toggling/resizing
    /// a virtual display so hardware cursor scaling uses the active monitor height (`1080P <-> 4K`).
    UpdateRemoteDesktopSize {
        width: u32,
        height: u32,
    },
    /// Updates the optional non-intrusive control-center chip for pulling lazily-announced remote
    /// clipboard files into local `CF_HDROP` / `file-url` (WeChat/QQ/unprivileged macOS fallback).
    SetRemoteClipboardHint(Option<String>),
    UpdateTitleStats(String),
    /// Updates docked top-bar latency/FPS pill, structured Status Details popover, and OS window title.
    UpdateHudTelemetry {
        title_suffix: String,
        pill_text: String,
        warn: bool,
        details: overlay::StatusDetailsSnapshot,
    },
    /// Network/reconnect status overlay banner (`None` clears the banner).
    SetOverlayStatus(Option<String>),
    /// Updates docked top-bar screen tabs & Control popover active selections.
    UpdateToolbarState {
        resolution: aether_codec::StreamResolution,
        resolution_label: String,
        scale_mode: DisplayScaleMode,
        scale_label: String,
        monitor_count: u8,
        active_monitor: u8,
        monitor_label: String,
        vdd_enabled: bool,
        active_is_vdd: bool,
        vdd_dims: (u32, u32),
        vdd_dpi: u16,
        degrade_mode: u8,
        yuv444_supported: bool,
        fps_cap: u8,
        audio_muted: bool,
        swap_ctrl_cmd: bool,
        clipboard_sync_enabled: bool,
        view_only: bool,
        privacy_screen: bool,
        block_local_input: bool,
    },
    /// Delivers a remote directory listing for the lightweight in-viewport file browser.
    RemoteDirListing {
        ok: bool,
        resolved_path: String,
        parent_path: Option<String>,
        entries: Vec<aether_proto::RemoteDirEntry>,
        error: Option<String>,
    },
    /// Updates file transfer progress/status in the file drawer.
    FileTransferStatus(String),
    /// Opens an embedded GPU-rendered native remote terminal tab inside the current viewport.
    OpenTerminalWindow(TerminalLaunchSpec),
    /// Appends raw remote PTY stdout/stderr bytes to a terminal tab.
    TerminalOutput {
        terminal_id: u64,
        bytes: Vec<u8>,
    },
    /// Updates the detected supported shells & OS display name for a specific Host session.
    UpdateHostTerminalShells {
        session_id: u64,
        available_shells: Vec<(String, String)>,
        os_name: String,
        error: Option<String>,
    },
    /// Notifies a terminal tab that the remote shell process exited.
    TerminalExited {
        terminal_id: u64,
        code: i32,
    },
    /// Notifies a terminal tab of a stream error / disconnect.
    TerminalError {
        terminal_id: u64,
        error: String,
    },
    /// Closes and removes all embedded terminals belonging exclusively to a disconnected Host session.
    CloseSessionTerminals {
        session_id: u64,
    },
    /// Delivered from the background native file picker when the user imports a custom terminal font.
    TerminalCustomFontPicked(PathBuf),
    /// Dispatched by the Windows `WH_KEYBOARD_LL` hook when the user invokes an explicit
    /// local Viewer `Ctrl+Alt+*` hotkey so the UI thread executes it without cross-thread races.
    #[cfg(target_os = "windows")]
    LocalHotkey {
        vk: u32,
        shift: bool,
    },
    /// Posted when the one-shot UI-thread `WH_KEYBOARD_LL` self-probe detects no callback
    /// delivery so the UI thread unhooks cleanly and switches to a dedicated hook thread.
    #[cfg(target_os = "windows")]
    FallbackToDedicatedHookThread,
    /// Posted by `ll_kbd_proc` on focus-boundary pre-grab `Win` release so `SendInput(VK_NONAME)`
    /// runs cleanly on the UI thread instead of synchronously inside the hook callback.
    #[cfg(target_os = "windows")]
    SendLocalWinMask,
    /// Updates the multi-device session list shown in the top-left switcher pill and dropdown.
    UpdateSessionTabs {
        sessions: Vec<overlay::SessionTabInfo>,
        active_peer_label: String,
        active_title_prefix: String,
    },
    /// Atomically binds the shared single viewport window to another hosted remote session.
    ActivateSession {
        session_id: u64,
        peer_label: String,
        title_prefix: String,
        desktop_size: (u32, u32),
        latest_frame: LatestFrameQueue,
        toolbar: Option<Box<ViewportEvent>>,
        hud: Option<Box<ViewportEvent>>,
        overlay_status: Option<String>,
        dir_listing: Option<Box<ViewportEvent>>,
        file_status: Option<String>,
        cursor_visible: bool,
    },
    /// Unminimizes and brings the single shared viewer window to the foreground.
    BringToFront,
    /// Posted by Launcher tray exit (`WM_AETHER_FORCE_QUIT`) to immediately send clean
    /// `ControlMessage::Disconnect` to the Host, uninstall `WH_KEYBOARD_LL`, and close without modal.
    ForceDisconnectAndExit,
    CloseSession,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct PresentUniforms {
    color_mode: u32,
    _pad0: u32,
    /// Top-left corner and size of the remote picture, as fractions of the surface.
    origin_x: f32,
    origin_y: f32,
    size_x: f32,
    size_y: f32,
    /// Luma sharpening strength when downscaling (0.0 disables).
    sharpen: f32,
    /// Source video texels covered by one output physical pixel (`vid_dim / rect_dim`).
    texels_per_px_x: f32,
    texels_per_px_y: f32,
    /// Contrast-adaptive sharpening strength used at 1:1 or when magnified (0.0 disables).
    cas_strength: f32,
    /// 1.0 when the picture is magnified through the Catmull-Rom kernel instead of bilinear.
    catmull_upscale: f32,
    /// Horizontal chroma-sample offset in chroma texels: +0.25 when the encoder measured
    /// left-sited chroma, 0 for center/unknown (keeps the historical sampling behavior).
    chroma_offset_x: f32,
}

/// Where the remote picture is drawn inside the window surface, in whole physical pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
struct PresentRect {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    /// The picture is shown at an exact whole-number scale (1x, 2x, ...), so nearest sampling
    /// gives a pixel-exact, sharp image.
    integer_scale: bool,
    sharpen: f32,
}

/// Direct zero-copy GPU textures imported from a platform native surface (`IOSurface` on macOS
/// Metal, `DMA-BUF` on Linux Vulkan), pinned alongside the backing `Arc<GpuDecodedSurface>` until
/// superseded so the decoder cannot recycle the surface while the GPU is still sampling it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
struct ImportedZeroCopyFrame {
    _surface: Arc<aether_codec::GpuDecodedSurface>,
    _tex_y: wgpu::Texture,
    _tex_uv: wgpu::Texture,
    bind_group: wgpu::BindGroup,
    bind_group_nearest: wgpu::BindGroup,
}

struct WgpuRenderCore {
    surface: wgpu::Surface<'static>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    surface_config: wgpu::SurfaceConfiguration,
    pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    sampler_nearest: wgpu::Sampler,
    uniform_buf: wgpu::Buffer,
    tex_y: wgpu::Texture,
    tex_uv_or_u: wgpu::Texture,
    tex_v: wgpu::Texture,
    zero_copy_uploader: gpu_zero_copy::GpuZeroCopyUploader,
    bind_group: wgpu::BindGroup,
    bind_group_nearest: wgpu::BindGroup,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    imported_frame: Option<ImportedZeroCopyFrame>,
    /// 1-frame GPU retirement pin so frame N-1's `IOSurface`/`DMA-BUF` stays alive until frame N+1
    /// arrives (preventing VideoToolbox/VAAPI surface reuse while Metal/Vulkan finishes scanout).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    prev_imported_frame: Option<ImportedZeroCopyFrame>,
    overlay_renderer: overlay::OverlayRenderer,
}

enum RenderBackend {
    Wgpu(Box<WgpuRenderCore>),
    #[cfg(target_os = "windows")]
    WinD3d11(Box<win_d3d11::WinD3d11Core>),
}

struct GpuVideoState {
    window: Arc<Window>,
    backend: RenderBackend,
    use_nearest: bool,
    video_width: u32,
    video_height: u32,
    chroma: ChromaMode,
    bt709: bool,
    chroma_siting: ChromaSiting,
    scale_mode: DisplayScaleMode,
    /// Manual scale override selected while already in fullscreen; reset to `None` when
    /// entering or leaving fullscreen so smart fullscreen rules apply automatically.
    fullscreen_scale_override: Option<DisplayScaleMode>,
    pan_x: f64,
    pan_y: f64,
    has_first_frame: bool,
    last_window_title: String,
    overlay_state: overlay::OverlayState,
    /// Shared GPU pipeline + font atlas rendering the active embedded remote terminal (lazy-initialized).
    terminal_renderer: Option<terminal_win::TerminalCanvasRenderer>,
    /// All open embedded remote terminals across connected Hosts (strictly filtered by `session_id`).
    terminals: Vec<terminal_win::EmbeddedTerminal>,
    /// Currently displayed embedded terminal in the viewport canvas (`None` = remote desktop view).
    active_terminal_id: Option<u64>,
    /// Active Host session ID (`0` in standalone single-session mode).
    active_session_id: u64,
    /// Remembers per-Host whether the user was viewing desktop (`None`) or a terminal (`Some(tid)`).
    last_terminal_by_session: HashMap<u64, Option<u64>>,
    /// Per-Host cached native shell catalog (`(shell_id, label)`, OS name, loaded flag, optional error).
    host_shells_by_session: HashMap<u64, HostShellCatalog>,
    /// Tracks whether the viewport window currently owns OS keyboard focus (solid vs hollow cursor).
    window_focused: bool,
}

#[derive(Debug, Clone, Default)]
struct HostShellCatalog {
    shells: Vec<(String, String)>,
    os_name: String,
    loaded: bool,
    error: Option<String>,
}

fn try_create_surface_adapter(
    backends: wgpu::Backends,
    window: &Arc<Window>,
) -> anyhow::Result<(wgpu::Surface<'static>, wgpu::Adapter)> {
    let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor {
        backends,
        ..Default::default()
    });

    let surface = instance
        .create_surface(window.clone())
        .context("failed to create wgpu window surface")?;

    let high_perf_requested = matches!(
        std::env::var("AETHER_GPU_HIGH_PERF")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "on" | "true" | "yes"
    );
    let preferred_power = if high_perf_requested {
        wgpu::PowerPreference::HighPerformance
    } else {
        // Lightweight YUV-to-RGB fullscreen blit + top bar renders in <0.2 ms on integrated GPUs;
        // preferring LowPower avoids waking discrete GPUs and loading a second ~100 MB dGPU DX12
        // driver stack on hybrid laptops/desktops.
        wgpu::PowerPreference::LowPower
    };
    let adapter = match pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
        power_preference: preferred_power,
        compatible_surface: Some(&surface),
        force_fallback_adapter: false,
    })) {
        Some(hw) => hw,
        None => pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::LowPower,
            compatible_surface: Some(&surface),
            force_fallback_adapter: true,
        }))
        .context("no hardware or fallback WARP GPU adapter found")?,
    };
    Ok((surface, adapter))
}

impl WgpuRenderCore {
    fn new(
        window: &Arc<Window>,
        win_size: PhysicalSize<u32>,
        vw: u32,
        vh: u32,
        initial_uniforms: &PresentUniforms,
    ) -> anyhow::Result<Self> {
        // On Windows try DX12 only first so Vulkan ICDs are not loaded into RAM (~50-100 MB saved).
        #[cfg(target_os = "windows")]
        let (surface, adapter) = try_create_surface_adapter(wgpu::Backends::DX12, window)
            .or_else(|_| {
                try_create_surface_adapter(wgpu::Backends::GL | wgpu::Backends::VULKAN, window)
            })?;
        #[cfg(not(target_os = "windows"))]
        let (surface, adapter) = try_create_surface_adapter(wgpu::Backends::all(), window)?;

        let device_desc = wgpu::DeviceDescriptor {
            label: Some("AetherDesk Low-Latency Viewport Device"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::default(),
            memory_hints: wgpu::MemoryHints::MemoryUsage,
        };
        #[cfg(target_os = "linux")]
        let (device, queue) =
            if let Some(pair) = gpu_zero_copy::try_request_linux_vulkan_dmabuf_device(
                &adapter,
                &device_desc,
            ) {
                pair
            } else {
                pollster::block_on(adapter.request_device(&device_desc, None))
                    .context("failed to request logical wgpu device")?
            };
        #[cfg(not(target_os = "linux"))]
        let (device, queue) = pollster::block_on(adapter.request_device(&device_desc, None))
            .context("failed to request logical wgpu device")?;

        let caps = surface.get_capabilities(&adapter);
        let surface_format = caps
            .formats
            .iter()
            .copied()
            .find(|f| !f.is_srgb())
            .unwrap_or(caps.formats[0]);

        let vsync_requested = matches!(
            std::env::var("AETHER_VSYNC")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "on" | "true" | "yes"
        );
        let tearing_requested = matches!(
            std::env::var("AETHER_ALLOW_TEARING")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "on" | "true" | "yes"
        );
        let _ = tearing_requested;
        let mailbox_requested = matches!(
            std::env::var("AETHER_PRESENT_MAILBOX")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "on" | "true" | "yes"
        );
        let order: &[wgpu::PresentMode] = if vsync_requested {
            &[wgpu::PresentMode::Fifo, wgpu::PresentMode::Mailbox]
        } else if mailbox_requested {
            &[
                wgpu::PresentMode::Mailbox,
                wgpu::PresentMode::Immediate,
                wgpu::PresentMode::Fifo,
            ]
        } else {
            &[
                wgpu::PresentMode::Immediate,
                wgpu::PresentMode::Mailbox,
                wgpu::PresentMode::Fifo,
            ]
        };
        let present_mode = order
            .iter()
            .copied()
            .find(|m| caps.present_modes.contains(m))
            .unwrap_or(wgpu::PresentMode::Fifo);
        tracing::info!("viewport present mode: {present_mode:?} (vsync_requested={vsync_requested})");

        let max_frame_latency = if present_mode == wgpu::PresentMode::Immediate {
            1
        } else {
            2
        };
        let surface_config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format: surface_format,
            width: win_size.width.max(1),
            height: win_size.height.max(1),
            present_mode,
            desired_maximum_frame_latency: max_frame_latency,
            alpha_mode: caps.alpha_modes[0],
            view_formats: vec![],
        };
        surface.configure(&device, &surface_config);

        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("YUV BT.709 Presenter Shader"),
            source: wgpu::ShaderSource::Wgsl(include_str!("../shaders/yuv_present.wgsl").into()),
        });

        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("YUV BindGroupLayout"),
            entries: &[
                texture_layout_entry(0),
                texture_layout_entry(1),
                texture_layout_entry(2),
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 4,
                    visibility: wgpu::ShaderStages::VERTEX | wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 5,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("YUV PipelineLayout"),
            bind_group_layouts: &[&bind_group_layout],
            push_constant_ranges: &[],
        });

        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("YUV Fullscreen Triangle Pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: surface_format,
                    blend: None,
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleList,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });

        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("YUV Linear Sampler"),
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            ..Default::default()
        });
        let sampler_nearest = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("YUV Nearest Sampler"),
            mag_filter: wgpu::FilterMode::Nearest,
            min_filter: wgpu::FilterMode::Nearest,
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            ..Default::default()
        });

        let uniform_buf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("PresentUniforms"),
            contents: bytemuck::bytes_of(initial_uniforms),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        });

        let (tex_y, tex_uv_or_u, tex_v, bind_group, bind_group_nearest) = Self::allocate_planes(
            &device,
            &bind_group_layout,
            (&sampler, &sampler_nearest),
            &uniform_buf,
            vw,
            vh,
            ChromaMode::Nv12,
        );
        let overlay_renderer = overlay::OverlayRenderer::new(&device, surface_format);

        Ok(Self {
            surface,
            device,
            queue,
            surface_config,
            pipeline,
            bind_group_layout,
            sampler,
            sampler_nearest,
            uniform_buf,
            tex_y,
            tex_uv_or_u,
            tex_v,
            zero_copy_uploader: gpu_zero_copy::GpuZeroCopyUploader::new(),
            bind_group,
            bind_group_nearest,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            imported_frame: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            prev_imported_frame: None,
            overlay_renderer,
        })
    }

    fn build_bind_groups(
        device: &wgpu::Device,
        layout: &wgpu::BindGroupLayout,
        samplers: (&wgpu::Sampler, &wgpu::Sampler),
        uniform_buf: &wgpu::Buffer,
        tex_y: &wgpu::Texture,
        tex_uv_or_u: &wgpu::Texture,
        tex_v: &wgpu::Texture,
    ) -> (wgpu::BindGroup, wgpu::BindGroup) {
        let view_y = tex_y.create_view(&wgpu::TextureViewDescriptor::default());
        let view_uv = tex_uv_or_u.create_view(&wgpu::TextureViewDescriptor::default());
        let view_v = tex_v.create_view(&wgpu::TextureViewDescriptor::default());

        let make_group = |sampler: &wgpu::Sampler, label: &str| {
            device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some(label),
                layout,
                entries: &[
                    wgpu::BindGroupEntry {
                        binding: 0,
                        resource: wgpu::BindingResource::TextureView(&view_y),
                    },
                    wgpu::BindGroupEntry {
                        binding: 1,
                        resource: wgpu::BindingResource::TextureView(&view_uv),
                    },
                    wgpu::BindGroupEntry {
                        binding: 2,
                        resource: wgpu::BindingResource::TextureView(&view_v),
                    },
                    wgpu::BindGroupEntry {
                        binding: 3,
                        resource: wgpu::BindingResource::Sampler(sampler),
                    },
                    wgpu::BindGroupEntry {
                        binding: 4,
                        resource: uniform_buf.as_entire_binding(),
                    },
                    wgpu::BindGroupEntry {
                        binding: 5,
                        resource: wgpu::BindingResource::Sampler(samplers.0),
                    },
                ],
            })
        };
        let bind_group = make_group(samplers.0, "YUV Plane BindGroup (linear)");
        let bind_group_nearest = make_group(samplers.1, "YUV Plane BindGroup (nearest)");
        (bind_group, bind_group_nearest)
    }

    #[allow(clippy::type_complexity)]
    fn allocate_planes(
        device: &wgpu::Device,
        layout: &wgpu::BindGroupLayout,
        samplers: (&wgpu::Sampler, &wgpu::Sampler),
        uniform_buf: &wgpu::Buffer,
        width: u32,
        height: u32,
        chroma: ChromaMode,
    ) -> (
        wgpu::Texture,
        wgpu::Texture,
        wgpu::Texture,
        wgpu::BindGroup,
        wgpu::BindGroup,
    ) {
        let tex_y = create_plane_2d(device, width, height, wgpu::TextureFormat::R8Unorm, "Plane Y");
        let (tex_uv_or_u, tex_v) = match chroma {
            ChromaMode::Nv12 => {
                let cw = (width / 2).max(1);
                let ch = (height / 2).max(1);
                let uv = create_plane_2d(
                    device,
                    cw,
                    ch,
                    wgpu::TextureFormat::Rg8Unorm,
                    "Plane UV (NV12)",
                );
                let dummy_v =
                    create_plane_2d(device, 1, 1, wgpu::TextureFormat::R8Unorm, "Unused Plane V");
                (uv, dummy_v)
            }
            ChromaMode::I420 => {
                let cw = (width / 2).max(1);
                let ch = (height / 2).max(1);
                let u = create_plane_2d(device, cw, ch, wgpu::TextureFormat::R8Unorm, "Plane U");
                let v = create_plane_2d(device, cw, ch, wgpu::TextureFormat::R8Unorm, "Plane V");
                (u, v)
            }
            ChromaMode::Yuv444 => {
                let u =
                    create_plane_2d(device, width, height, wgpu::TextureFormat::R8Unorm, "Plane U");
                let v =
                    create_plane_2d(device, width, height, wgpu::TextureFormat::R8Unorm, "Plane V");
                (u, v)
            }
        };
        let (bind_group, bind_group_nearest) = Self::build_bind_groups(
            device,
            layout,
            samplers,
            uniform_buf,
            &tex_y,
            &tex_uv_or_u,
            &tex_v,
        );
        (tex_y, tex_uv_or_u, tex_v, bind_group, bind_group_nearest)
    }
}

impl RenderBackend {
    #[inline]
    fn as_wgpu_mut(&mut self) -> Option<&mut WgpuRenderCore> {
        match self {
            Self::Wgpu(w) => Some(w),
            #[cfg(target_os = "windows")]
            Self::WinD3d11(_) => None,
        }
    }
}

impl GpuVideoState {
    fn new(
        window: Arc<Window>,
        initial_w: u32,
        initial_h: u32,
        scale_mode: DisplayScaleMode,
        peer_label: String,
    ) -> anyhow::Result<Self> {
        #[cfg(target_os = "windows")]
        let win_size =
            win32_viewport::query_client_size(&window).unwrap_or_else(|| window.inner_size());
        #[cfg(not(target_os = "windows"))]
        let win_size = window.inner_size();

        let vw = initial_w.max(2) & !1;
        let vh = initial_h.max(2) & !1;
        let dpi_scale = window.scale_factor().max(1.0);
        let ui_scale = dpi_scale.clamp(1.0, 2.25) as f32;
        let initial_fs = window.fullscreen().is_some();
        let top_px = overlay::effective_top_bar_height_px(ui_scale, initial_fs);
        let (uniforms, rect) = compute_present_uniforms_for_viewport(
            win_size.width.max(1),
            win_size.height.max(1),
            top_px,
            vw,
            vh,
            ChromaMode::Nv12,
            true,
            ChromaSiting::Unknown,
            scale_mode,
            initial_fs,
            None,
            dpi_scale,
            0.0,
            0.0,
        );

        #[cfg(target_os = "windows")]
        let backend = if !win_d3d11::prefer_wgpu_backend() {
            match win32_viewport::window_hwnd(&window)
                .ok_or_else(|| anyhow::anyhow!("missing Win32 HWND"))
                .and_then(|hwnd| {
                    win_d3d11::WinD3d11Core::new(
                        hwnd,
                        win_size.width.max(1),
                        win_size.height.max(1),
                        vw,
                        vh,
                        &uniforms,
                    )
                }) {
                Ok(d3d) => RenderBackend::WinD3d11(Box::new(d3d)),
                Err(err) => {
                    tracing::warn!(
                        "Native Windows D3D11 presenter unavailable ({err:#}); falling back to wgpu"
                    );
                    RenderBackend::Wgpu(Box::new(WgpuRenderCore::new(
                        &window, win_size, vw, vh, &uniforms,
                    )?))
                }
            }
        } else {
            tracing::info!("using default wgpu viewport backend (set AETHER_RENDER_BACKEND=d3d11 to opt into the native D3D11 presenter)");
            RenderBackend::Wgpu(Box::new(WgpuRenderCore::new(
                &window, win_size, vw, vh, &uniforms,
            )?))
        };

        #[cfg(not(target_os = "windows"))]
        let backend = RenderBackend::Wgpu(Box::new(WgpuRenderCore::new(
            &window, win_size, vw, vh, &uniforms,
        )?));

        let mut overlay_state = overlay::OverlayState::default();
        overlay_state.peer_label = peer_label;
        overlay_state.scale_mode = scale_mode;
        overlay_state.scale_label = scale_mode.zh_label().to_string();
        overlay_state.is_fullscreen = initial_fs;
        overlay_state.is_maximized = window.is_maximized();
        #[cfg(target_os = "windows")]
        {
            overlay_state.sys_key_grab = win_ll_hook::is_capture_enabled();
        }

        Ok(Self {
            window,
            backend,
            use_nearest: rect.integer_scale,
            video_width: vw,
            video_height: vh,
            chroma: ChromaMode::Nv12,
            bt709: true,
            chroma_siting: ChromaSiting::Unknown,
            scale_mode,
            fullscreen_scale_override: None,
            pan_x: 0.0,
            pan_y: 0.0,
            has_first_frame: false,
            last_window_title: String::new(),
            overlay_state,
            terminal_renderer: None,
            terminals: Vec::new(),
            active_terminal_id: None,
            active_session_id: 0,
            last_terminal_by_session: HashMap::new(),
            host_shells_by_session: HashMap::new(),
            window_focused: true,
        })
    }

    #[inline]
    fn surface_width(&self) -> u32 {
        match &self.backend {
            RenderBackend::Wgpu(w) => w.surface_config.width,
            #[cfg(target_os = "windows")]
            RenderBackend::WinD3d11(d) => d.surface_width,
        }
    }

    #[inline]
    fn surface_height(&self) -> u32 {
        match &self.backend {
            RenderBackend::Wgpu(w) => w.surface_config.height,
            #[cfg(target_os = "windows")]
            RenderBackend::WinD3d11(d) => d.surface_height,
        }
    }

    fn shrink_for_minimize(&mut self) {
        match &mut self.backend {
            RenderBackend::Wgpu(w) => {
                w.overlay_renderer.shrink_for_minimize(&w.device);
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                {
                    w.imported_frame = None;
                    w.prev_imported_frame = None;
                }
                if let Some(tr) = &mut self.terminal_renderer {
                    tr.release_canvas_buffers(Some(&w.device));
                }
            }
            #[cfg(target_os = "windows")]
            RenderBackend::WinD3d11(d) => {
                d.shrink_for_minimize();
                if let Some(tr) = &mut self.terminal_renderer {
                    tr.release_canvas_buffers(None);
                }
            }
        }
        self.overlay_state.dirty = true;
    }

    fn ensure_terminal_renderer(&mut self) -> &mut terminal_win::TerminalCanvasRenderer {
        let backend = &self.backend;
        self.terminal_renderer.get_or_insert_with(|| match backend {
            RenderBackend::Wgpu(w) => {
                terminal_win::TerminalCanvasRenderer::new(&w.device, w.surface_config.format)
            }
            #[cfg(target_os = "windows")]
            RenderBackend::WinD3d11(_) => terminal_win::TerminalCanvasRenderer::new_cpu_only(),
        })
    }

    fn maybe_release_terminal_buffers(&mut self) {
        if self.terminals.is_empty() {
            self.terminal_renderer = None;
            #[cfg(target_os = "windows")]
            if let RenderBackend::WinD3d11(d) = &mut self.backend {
                d.release_terminal_gpu_tex();
            }
        } else if self.active_terminal_id.is_none() {
            match &mut self.backend {
                RenderBackend::Wgpu(w) => {
                    if let Some(tr) = &mut self.terminal_renderer {
                        tr.release_canvas_buffers(Some(&w.device));
                    }
                }
                #[cfg(target_os = "windows")]
                RenderBackend::WinD3d11(d) => {
                    d.release_terminal_gpu_tex();
                    if let Some(tr) = &mut self.terminal_renderer {
                        tr.release_canvas_buffers(None);
                    }
                }
            }
        }
    }

    fn sync_terminal_font_overlay(&mut self) {
        let _ = self.ensure_terminal_renderer();
        let tr = self
            .terminal_renderer
            .as_ref()
            .expect("terminal renderer initialized");
        self.overlay_state.terminal_font_family = tr.prefs.font_family.clone();
        self.overlay_state.terminal_custom_font_label = tr.prefs.custom_font_label();
        self.overlay_state.terminal_cjk_fallback = tr.prefs.cjk_fallback.clone();
        self.overlay_state.terminal_font_size = tr.prefs.font_size;
        self.overlay_state.terminal_line_height_pct = tr.prefs.line_height_pct;
        self.overlay_state.terminal_mono_fonts =
            tr.mono_fonts.iter().map(|f| f.family.clone()).collect();
        self.overlay_state.terminal_cjk_fonts =
            tr.cjk_fonts.iter().map(|f| f.family.clone()).collect();
        self.overlay_state.dirty = true;
    }

    fn sync_terminal_overlay(&mut self) {
        let sid = self.active_session_id;
        let active_tid = self.active_terminal_id;
        let mut tabs: Vec<(u32, overlay::TerminalTabInfo)> = self
            .terminals
            .iter()
            .filter(|t| t.session_id == sid)
            .map(|t| (t.label_index, t.summary(Some(t.terminal_id) == active_tid)))
            .collect();
        tabs.sort_by_key(|(idx, _)| *idx);
        self.overlay_state.terminals = tabs.into_iter().map(|(_, info)| info).collect();
        self.overlay_state.active_terminal_id = active_tid;

        if let Some(cat) = self.host_shells_by_session.get(&sid) {
            self.overlay_state.terminal_available_shells = cat.shells.clone();
            self.overlay_state.terminal_host_os = cat.os_name.clone();
            self.overlay_state.terminal_shells_loading = !cat.loaded && cat.shells.is_empty();
            self.overlay_state.terminal_shells_error = cat.error.clone();
        } else if let Some(term) = self
            .terminals
            .iter()
            .find(|t| t.session_id == sid && !t.available_shells.is_empty())
        {
            self.overlay_state.terminal_available_shells = term.available_shells.clone();
            self.overlay_state.terminal_host_os = term.os_name.clone();
            self.overlay_state.terminal_shells_loading = false;
            self.overlay_state.terminal_shells_error = None;
        } else {
            self.overlay_state.terminal_available_shells.clear();
            self.overlay_state.terminal_host_os.clear();
            self.overlay_state.terminal_shells_loading = false;
            self.overlay_state.terminal_shells_error = None;
        }
        self.overlay_state.dirty = true;
    }

    fn set_active_terminal(&mut self, tid: Option<u64>) {
        let sid = self.active_session_id;
        let validated = tid.filter(|id| {
            self.terminals
                .iter()
                .any(|t| t.terminal_id == *id && t.session_id == sid)
        });
        self.active_terminal_id = validated;
        self.last_terminal_by_session.insert(sid, validated);
        self.maybe_release_terminal_buffers();
        self.sync_terminal_overlay();
    }

    fn close_terminal(&mut self, tid: u64) {
        if let Some(pos) = self.terminals.iter().position(|t| t.terminal_id == tid) {
            let removed = self.terminals.remove(pos);
            removed.close_remote();
            let sid = removed.session_id;
            if self.last_terminal_by_session.get(&sid) == Some(&Some(tid)) {
                let fallback = self
                    .terminals
                    .iter()
                    .rev()
                    .find(|t| t.session_id == sid)
                    .map(|t| t.terminal_id);
                self.last_terminal_by_session.insert(sid, fallback);
            }
            if self.active_terminal_id == Some(tid) {
                let next_active = self
                    .terminals
                    .iter()
                    .rev()
                    .find(|t| t.session_id == self.active_session_id)
                    .map(|t| t.terminal_id);
                self.active_terminal_id = next_active;
                self.last_terminal_by_session
                    .insert(self.active_session_id, next_active);
            }
            self.maybe_release_terminal_buffers();
            self.sync_terminal_overlay();
        }
    }

    fn close_session_terminals(&mut self, session_id: u64) {
        for t in self.terminals.iter().filter(|t| t.session_id == session_id) {
            t.close_remote();
        }
        self.terminals.retain(|t| t.session_id != session_id);
        self.last_terminal_by_session.remove(&session_id);
        self.host_shells_by_session.remove(&session_id);
        if self.active_session_id == session_id {
            self.active_terminal_id = None;
            self.maybe_release_terminal_buffers();
            self.sync_terminal_overlay();
        } else {
            self.maybe_release_terminal_buffers();
        }
    }

    fn close_all_terminals(&mut self) {
        for t in &self.terminals {
            t.close_remote();
        }
        self.terminals.clear();
        self.last_terminal_by_session.clear();
        self.host_shells_by_session.clear();
        self.active_terminal_id = None;
        self.maybe_release_terminal_buffers();
        self.sync_terminal_overlay();
    }

    fn active_terminal(&self) -> Option<&terminal_win::EmbeddedTerminal> {
        let tid = self.active_terminal_id?;
        self.terminals.iter().find(|t| t.terminal_id == tid)
    }

    fn active_terminal_mut(&mut self) -> Option<&mut terminal_win::EmbeddedTerminal> {
        let tid = self.active_terminal_id?;
        self.terminals.iter_mut().find(|t| t.terminal_id == tid)
    }

    fn estimate_terminal_grid(&mut self) -> (u16, u16) {
        let top_px = self.top_bar_px();
        let cw = self.surface_width().max(1);
        let ch = self.surface_height().saturating_sub(top_px).max(1);
        let sf = self.window.scale_factor();
        self.ensure_terminal_renderer().estimate_grid(cw, ch, sf)
    }

    fn live_client_size(&self) -> PhysicalSize<u32> {
        #[cfg(target_os = "windows")]
        if let Some(sz) = win32_viewport::query_client_size(&self.window) {
            return sz;
        }
        self.window.inner_size()
    }

    fn resize(&mut self, new_size: PhysicalSize<u32>) {
        if new_size.width == 0 || new_size.height == 0 {
            return;
        }
        match &mut self.backend {
            RenderBackend::Wgpu(w) => {
                w.surface_config.width = new_size.width;
                w.surface_config.height = new_size.height;
                w.surface.configure(&w.device, &w.surface_config);
            }
            #[cfg(target_os = "windows")]
            RenderBackend::WinD3d11(d) => {
                d.resize(new_size.width, new_size.height);
            }
        }
        self.refresh_uniforms();
    }

    fn ui_scale(&self) -> f32 {
        self.window.scale_factor().clamp(1.0, 2.25) as f32
    }

    fn is_fullscreen_now(&self) -> bool {
        self.overlay_state.is_fullscreen || self.window.fullscreen().is_some()
    }

    fn effective_scale_mode(&self) -> Option<DisplayScaleMode> {
        if self.is_fullscreen_now() {
            self.fullscreen_scale_override
        } else {
            Some(self.scale_mode)
        }
    }

    fn top_bar_px(&self) -> u32 {
        overlay::effective_top_bar_height_px(self.ui_scale(), self.is_fullscreen_now())
    }

    fn present_rect(&self) -> PresentRect {
        compute_present_rect_for_viewport(
            self.surface_width(),
            self.surface_height(),
            self.top_bar_px(),
            self.video_width,
            self.video_height,
            self.scale_mode,
            self.is_fullscreen_now(),
            self.fullscreen_scale_override,
            self.window.scale_factor().max(1.0),
            self.pan_x,
            self.pan_y,
        )
    }

    fn set_scale_mode(&mut self, mode: DisplayScaleMode) {
        self.scale_mode = mode;
        self.pan_x = 0.0;
        self.pan_y = 0.0;
        self.refresh_uniforms();
    }

    fn set_pan_deferred(&mut self, pan_x: f64, pan_y: f64) {
        if (pan_x - self.pan_x).abs() > 0.5 || (pan_y - self.pan_y).abs() > 0.5 {
            self.pan_x = pan_x;
            self.pan_y = pan_y;
            self.refresh_uniforms();
            self.window.request_redraw();
        }
    }

    fn refresh_uniforms(&mut self) {
        let (uniforms, rect) = compute_present_uniforms_for_viewport(
            self.surface_width(),
            self.surface_height(),
            self.top_bar_px(),
            self.video_width,
            self.video_height,
            self.chroma,
            self.bt709,
            self.chroma_siting,
            self.scale_mode,
            self.is_fullscreen_now(),
            self.fullscreen_scale_override,
            self.window.scale_factor().max(1.0),
            self.pan_x,
            self.pan_y,
        );
        self.use_nearest = rect.integer_scale;
        match &mut self.backend {
            RenderBackend::Wgpu(w) => {
                w.queue
                    .write_buffer(&w.uniform_buf, 0, bytemuck::bytes_of(&uniforms));
            }
            #[cfg(target_os = "windows")]
            RenderBackend::WinD3d11(d) => {
                d.update_present_uniforms(&uniforms, self.video_width, self.video_height);
            }
        }
    }

    fn upload_and_present(&mut self, frame: &DecodedYuvPlanes) {
        match &mut self.backend {
            #[cfg(target_os = "windows")]
            RenderBackend::WinD3d11(d) => {
                if frame.width < 2
                    || frame.height < 2
                    || frame.width > 16384
                    || frame.height > 16384
                {
                    return;
                }
                self.video_width = frame.width;
                self.video_height = frame.height;
                self.chroma = frame.chroma;
                self.bt709 = frame.bt709;
                self.chroma_siting = frame.chroma_siting;
                let _used_zero_copy = d.upload_frame(frame);
                // Always sync cbuffer (no-op when unchanged) so `uv_scale` updates immediately
                // on the exact frame VRAM zero-copy engages or resolution changes.
                self.refresh_uniforms();
                self.has_first_frame = true;
                if self.active_terminal_id.is_none() {
                    self.render_current();
                }
            }
            RenderBackend::Wgpu(_) => {
                let max_dim = match &self.backend {
                    RenderBackend::Wgpu(w) => w.device.limits().max_texture_dimension_2d,
                    #[cfg(target_os = "windows")]
                    RenderBackend::WinD3d11(_) => unreachable!(),
                };
                if frame.width < 2
                    || frame.height < 2
                    || frame.width > max_dim
                    || frame.height > max_dim
                {
                    tracing::warn!(
                        "skipping frame with out-of-range GPU texture dimensions {}x{} (device max={max_dim})",
                        frame.width,
                        frame.height
                    );
                    return;
                }
                let dims_or_chroma_changed = frame.width != self.video_width
                    || frame.height != self.video_height
                    || frame.chroma != self.chroma;
                let bt709_changed = frame.bt709 != self.bt709;
                let siting_changed = frame.chroma_siting != self.chroma_siting;
                if dims_or_chroma_changed {
                    self.video_width = frame.width;
                    self.video_height = frame.height;
                    self.chroma = frame.chroma;
                    self.bt709 = frame.bt709;
                    self.chroma_siting = frame.chroma_siting;
                    if let Some(w) = self.backend.as_wgpu_mut() {
                        let (ty, tuv, tv, bg, bg_nearest) = WgpuRenderCore::allocate_planes(
                            &w.device,
                            &w.bind_group_layout,
                            (&w.sampler, &w.sampler_nearest),
                            &w.uniform_buf,
                            frame.width,
                            frame.height,
                            frame.chroma,
                        );
                        w.tex_y = ty;
                        w.tex_uv_or_u = tuv;
                        w.tex_v = tv;
                        w.bind_group = bg;
                        w.bind_group_nearest = bg_nearest;
                    }
                    self.refresh_uniforms();
                } else if bt709_changed || siting_changed {
                    self.bt709 = frame.bt709;
                    self.chroma_siting = frame.chroma_siting;
                    self.refresh_uniforms();
                }

                if let Some(w) = self.backend.as_wgpu_mut() {
                    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(unused_mut))]
                    let mut direct_imported = false;

                    #[cfg(target_os = "macos")]
                    if frame.chroma == ChromaMode::Nv12 {
                        if let Some(ref surf) = frame.gpu_surface {
                            if let Some((imp_y, imp_uv)) =
                                gpu_zero_copy::try_import_mac_iosurface_textures(
                                    &w.device,
                                    surf,
                                    frame.width,
                                    frame.height,
                                )
                            {
                                let (bg, bg_near) = WgpuRenderCore::build_bind_groups(
                                    &w.device,
                                    &w.bind_group_layout,
                                    (&w.sampler, &w.sampler_nearest),
                                    &w.uniform_buf,
                                    &imp_y,
                                    &imp_uv,
                                    &w.tex_v,
                                );
                                w.prev_imported_frame = w.imported_frame.replace(
                                    ImportedZeroCopyFrame {
                                        _surface: Arc::clone(surf),
                                        _tex_y: imp_y,
                                        _tex_uv: imp_uv,
                                        bind_group: bg,
                                        bind_group_nearest: bg_near,
                                    },
                                );
                                w.zero_copy_uploader
                                    .record_direct_gpu_import("Metal IOSurface零拷贝");
                                direct_imported = true;
                            }
                        }
                    }

                    #[cfg(target_os = "linux")]
                    if !direct_imported && frame.chroma == ChromaMode::Nv12 {
                        if let Some(ref surf) = frame.gpu_surface {
                            if let Some((imp_y, imp_uv)) =
                                gpu_zero_copy::try_import_linux_dmabuf_textures(
                                    &w.device,
                                    surf,
                                    frame.width,
                                    frame.height,
                                )
                            {
                                let (bg, bg_near) = WgpuRenderCore::build_bind_groups(
                                    &w.device,
                                    &w.bind_group_layout,
                                    (&w.sampler, &w.sampler_nearest),
                                    &w.uniform_buf,
                                    &imp_y,
                                    &imp_uv,
                                    &w.tex_v,
                                );
                                w.prev_imported_frame = w.imported_frame.replace(
                                    ImportedZeroCopyFrame {
                                        _surface: Arc::clone(surf),
                                        _tex_y: imp_y,
                                        _tex_uv: imp_uv,
                                        bind_group: bg,
                                        bind_group_nearest: bg_near,
                                    },
                                );
                                w.zero_copy_uploader
                                    .record_direct_gpu_import("Vulkan DMA-BUF零拷贝");
                                direct_imported = true;
                            }
                        }
                    }

                    if !direct_imported {
                        #[cfg(any(target_os = "macos", target_os = "linux"))]
                        {
                            w.prev_imported_frame = w.imported_frame.take();
                        }
                        let _used_zero_copy = w.zero_copy_uploader.upload_frame(
                            &w.queue,
                            &w.tex_y,
                            &w.tex_uv_or_u,
                            &w.tex_v,
                            frame,
                        );
                    }
                }

                self.has_first_frame = true;
                if self.active_terminal_id.is_none() {
                    self.render_current();
                }
            }
        }
    }

    fn render_current(&mut self) {
        if self.window.is_minimized().unwrap_or(false) {
            return;
        }
        let live_size = self.live_client_size();
        if live_size.width == 0 || live_size.height == 0 {
            return;
        }
        if live_size.width != self.surface_width() || live_size.height != self.surface_height() {
            self.resize(live_size);
        }

        let now_fs = self.window.fullscreen().is_some();
        let now_max = self.window.is_maximized();
        let fs_changed = self.overlay_state.is_fullscreen != now_fs;
        if fs_changed || self.overlay_state.is_maximized != now_max {
            self.overlay_state.is_fullscreen = now_fs;
            self.overlay_state.is_maximized = now_max;
            if fs_changed {
                self.fullscreen_scale_override = None;
                self.pan_x = 0.0;
                self.pan_y = 0.0;
                #[cfg(target_os = "windows")]
                win32_viewport::set_window_fullscreen_state(&self.window, now_fs);
            }
            self.overlay_state.dirty = true;
        }
        if fs_changed {
            self.refresh_uniforms();
        }

        let ui_scale = self.ui_scale();

        match &mut self.backend {
            #[cfg(target_os = "windows")]
            RenderBackend::WinD3d11(d) => {
                let tex_h = d.surface_height.max(1);
                let top_px = overlay::effective_top_bar_height_px(ui_scale, now_fs)
                    .min(tex_h.saturating_sub(1));
                let active_term = if let Some(tid) = self.active_terminal_id {
                    let tr = self
                        .terminal_renderer
                        .get_or_insert_with(terminal_win::TerminalCanvasRenderer::new_cpu_only);
                    self.terminals
                        .iter_mut()
                        .find(|t| t.terminal_id == tid)
                        .map(|term| (tr, term))
                } else {
                    None
                };
                d.render_frame(
                    &self.window,
                    ui_scale,
                    top_px,
                    now_fs,
                    self.has_first_frame,
                    self.use_nearest,
                    self.window_focused,
                    &mut self.overlay_state,
                    active_term,
                );
            }
            RenderBackend::Wgpu(_) => {
                let output = {
                    let w = self.backend.as_wgpu_mut().expect("wgpu backend");
                    match w.surface.get_current_texture() {
                        Ok(tex) => tex,
                        Err(wgpu::SurfaceError::Lost | wgpu::SurfaceError::Outdated) => {
                            let sz = self.live_client_size();
                            if sz.width > 0 && sz.height > 0 {
                                if let Some(w2) = self.backend.as_wgpu_mut() {
                                    w2.surface_config.width = sz.width;
                                    w2.surface_config.height = sz.height;
                                }
                                self.refresh_uniforms();
                            }
                            let w2 = self.backend.as_wgpu_mut().expect("wgpu backend");
                            w2.surface.configure(&w2.device, &w2.surface_config);
                            match w2.surface.get_current_texture() {
                                Ok(tex) => tex,
                                Err(_) => return,
                            }
                        }
                        Err(_) => return,
                    }
                };

                let tex_w = output.texture.width().max(1);
                let tex_h = output.texture.height().max(1);
                if tex_w != self.surface_width() || tex_h != self.surface_height() {
                    if let Some(w) = self.backend.as_wgpu_mut() {
                        w.surface_config.width = tex_w;
                        w.surface_config.height = tex_h;
                    }
                    self.refresh_uniforms();
                }

                let clear_color = if now_fs {
                    wgpu::Color {
                        r: 0.0,
                        g: 0.0,
                        b: 0.0,
                        a: 1.0,
                    }
                } else {
                    wgpu::Color {
                        r: 0.945,
                        g: 0.961,
                        b: 0.976,
                        a: 1.0,
                    }
                };

                let top_px = overlay::effective_top_bar_height_px(ui_scale, now_fs)
                    .min(tex_h.saturating_sub(1));
                let showing_terminal = self.active_terminal_id.is_some();

                let w = self.backend.as_wgpu_mut().expect("wgpu backend");
                if let Some(tid) = self.active_terminal_id {
                    let tr = self.terminal_renderer.get_or_insert_with(|| {
                        terminal_win::TerminalCanvasRenderer::new(
                            &w.device,
                            w.surface_config.format,
                        )
                    });
                    if let Some(term) = self.terminals.iter_mut().find(|t| t.terminal_id == tid) {
                        let canvas_w = tex_w.max(1);
                        let canvas_h = tex_h.saturating_sub(top_px).max(1);
                        tr.prepare(
                            &w.device,
                            &w.queue,
                            &self.window,
                            canvas_w,
                            canvas_h,
                            top_px,
                            self.window_focused,
                            term,
                        );
                    }
                }
                let maybe_backdrop = w.overlay_renderer.prepare(
                    &w.device,
                    &w.queue,
                    tex_w,
                    tex_h,
                    ui_scale,
                    &mut self.overlay_state,
                );

                let view = output
                    .texture
                    .create_view(&wgpu::TextureViewDescriptor::default());
                let mut encoder = w
                    .device
                    .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                        label: Some("Viewport Present Encoder"),
                    });

                // Borrow disjoint bind-group fields directly so `maybe_backdrop` (`&w.overlay_renderer`)
                // stays live across both render passes without conflicting with `&w`.
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let (active_bg, active_bg_nearest) = if let Some(ref imp) = w.imported_frame {
                    (&imp.bind_group, &imp.bind_group_nearest)
                } else {
                    (&w.bind_group, &w.bind_group_nearest)
                };
                #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                let (active_bg, active_bg_nearest) = (&w.bind_group, &w.bind_group_nearest);

                if let Some((bd_view, bd_w, bd_h)) = maybe_backdrop {
                    let mut bd_pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                        label: Some("Glass Backdrop Pass"),
                        color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                            view: bd_view,
                            resolve_target: None,
                            ops: wgpu::Operations {
                                load: wgpu::LoadOp::Clear(clear_color),
                                store: wgpu::StoreOp::Store,
                            },
                        })],
                        depth_stencil_attachment: None,
                        timestamp_writes: None,
                        occlusion_query_set: None,
                    });
                    if showing_terminal {
                        let bd_top =
                            (f64::from(top_px) * f64::from(bd_h) / f64::from(tex_h.max(1))).round()
                                as f32;
                        let bd_ch = (bd_h as f32 - bd_top).max(1.0);
                        bd_pass.set_viewport(0.0, bd_top, bd_w as f32, bd_ch, 0.0, 1.0);
                        if let Some(tr) = &self.terminal_renderer {
                            tr.draw(&mut bd_pass);
                        }
                    } else {
                        bd_pass.set_viewport(0.0, 0.0, bd_w as f32, bd_h as f32, 0.0, 1.0);
                        if self.has_first_frame {
                            bd_pass.set_pipeline(&w.pipeline);
                            bd_pass.set_bind_group(0, active_bg, &[]);
                            bd_pass.draw(0..3, 0..1);
                        }
                    }
                }

                {
                    let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                        label: Some("YUV Present Pass"),
                        color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                            view: &view,
                            resolve_target: None,
                            ops: wgpu::Operations {
                                load: wgpu::LoadOp::Clear(clear_color),
                                store: wgpu::StoreOp::Store,
                            },
                        })],
                        depth_stencil_attachment: None,
                        timestamp_writes: None,
                        occlusion_query_set: None,
                    });
                    if showing_terminal {
                        let canvas_h = tex_h.saturating_sub(top_px).max(1);
                        rpass.set_viewport(
                            0.0,
                            top_px as f32,
                            tex_w as f32,
                            canvas_h as f32,
                            0.0,
                            1.0,
                        );
                        rpass.set_scissor_rect(0, top_px, tex_w, canvas_h);
                        if let Some(tr) = &self.terminal_renderer {
                            tr.draw(&mut rpass);
                        }
                        rpass.set_viewport(0.0, 0.0, tex_w as f32, tex_h as f32, 0.0, 1.0);
                    } else {
                        rpass.set_viewport(0.0, 0.0, tex_w as f32, tex_h as f32, 0.0, 1.0);
                        if self.has_first_frame {
                            rpass.set_scissor_rect(
                                0,
                                top_px,
                                tex_w,
                                tex_h.saturating_sub(top_px).max(1),
                            );
                            rpass.set_pipeline(&w.pipeline);
                            let group = if self.use_nearest {
                                active_bg_nearest
                            } else {
                                active_bg
                            };
                            rpass.set_bind_group(0, group, &[]);
                            rpass.draw(0..3, 0..1);
                        }
                    }
                    w.overlay_renderer.draw(&mut rpass, tex_w, tex_h);
                }

                w.queue.submit(std::iter::once(encoder.finish()));
                output.present();
            }
        }
    }

    /// Maps physical cursor coordinates in window space into aspect-corrected 0..=65535 desktop
    /// coordinates, clamped to the edge of the remote picture. The flag is `false` when the pointer is
    /// over the docked top header bar or letterbox/pillarbox bars instead of the remote picture.
    fn map_window_pos_to_norm(&self, pos: PhysicalPosition<f64>) -> ((u16, u16), bool) {
        let top_f = f64::from(self.top_bar_px());
        let rect = self.present_rect();
        let uv_x = (pos.x - rect.x) / rect.w.max(1.0);
        let uv_y = (pos.y - rect.y) / rect.h.max(1.0);
        let inside = pos.y >= top_f && (0.0..=1.0).contains(&uv_x) && (0.0..=1.0).contains(&uv_y);
        let norm_x = (uv_x.clamp(0.0, 1.0) * 65535.0).round() as u16;
        let norm_y = (uv_y.clamp(0.0, 1.0) * 65535.0).round() as u16;
        ((norm_x, norm_y), inside)
    }
}

fn texture_layout_entry(binding: u32) -> wgpu::BindGroupLayoutEntry {
    wgpu::BindGroupLayoutEntry {
        binding,
        visibility: wgpu::ShaderStages::FRAGMENT,
        ty: wgpu::BindingType::Texture {
            sample_type: wgpu::TextureSampleType::Float { filterable: true },
            view_dimension: wgpu::TextureViewDimension::D2,
            multisampled: false,
        },
        count: None,
    }
}

fn create_plane_2d(
    device: &wgpu::Device,
    width: u32,
    height: u32,
    format: wgpu::TextureFormat,
    label: &str,
) -> wgpu::Texture {
    device.create_texture(&wgpu::TextureDescriptor {
        label: Some(label),
        size: wgpu::Extent3d {
            width: width.max(1),
            height: height.max(1),
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format,
        usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
        view_formats: &[],
    })
}

fn fit_present_rect(surf_w: u32, surf_h: u32, vid_w: u32, vid_h: u32) -> PresentRect {
    let sw = f64::from(surf_w.max(1));
    let sh = f64::from(surf_h.max(1));
    let vw = f64::from(vid_w.max(1));
    let vh = f64::from(vid_h.max(1));

    let fit = (sw / vw).min(sh / vh);
    let whole = fit.round();
    let integer_scale = whole >= 1.0 && (fit - whole).abs() <= whole * 1e-3;
    let scale = if integer_scale { whole } else { fit };
    let w = (vw * scale).round().clamp(1.0, sw);
    let h = (vh * scale).round().clamp(1.0, sh);
    let downscaled = w < vw * 0.99 || h < vh * 0.99;
    PresentRect {
        x: ((sw - w) / 2.0).floor().max(0.0),
        y: ((sh - h) / 2.0).floor().max(0.0),
        w,
        h,
        integer_scale,
        sharpen: if downscaled { 0.34 } else { 0.0 },
    }
}

/// Computes the destination rectangle for the remote picture strictly below `top_inset`
/// inside the surface according to [`DisplayScaleMode`] and optional pan offsets.
#[allow(clippy::too_many_arguments)]
fn compute_present_rect_with_scale(
    surf_w: u32,
    surf_h: u32,
    top_inset: u32,
    vid_w: u32,
    vid_h: u32,
    scale_mode: DisplayScaleMode,
    pan_x: f64,
    pan_y: f64,
) -> PresentRect {
    let inset = top_inset.min(surf_h.saturating_sub(1));
    let canvas_h = surf_h.saturating_sub(inset).max(1);
    let top_f = f64::from(inset);
    let sw = f64::from(surf_w.max(1));
    let ch = f64::from(canvas_h);
    let vw = f64::from(vid_w.max(1));
    let vh = f64::from(vid_h.max(1));

    match scale_mode {
        DisplayScaleMode::Fit => {
            let mut r = fit_present_rect(surf_w, canvas_h, vid_w, vid_h);
            r.y += top_f;
            r
        }
        DisplayScaleMode::Original100 => {
            let x = if vw > sw {
                -pan_x.clamp(0.0, vw - sw).round()
            } else {
                ((sw - vw) / 2.0).floor()
            };
            let y = top_f
                + if vh > ch {
                    -pan_y.clamp(0.0, vh - ch).round()
                } else {
                    ((ch - vh) / 2.0).floor()
                };
            PresentRect {
                x,
                y,
                w: vw,
                h: vh,
                integer_scale: true,
                sharpen: 0.0,
            }
        }
        DisplayScaleMode::Zoom150 => {
            let w = (vw * 1.5).round();
            let h = (vh * 1.5).round();
            let x = if w > sw {
                -pan_x.clamp(0.0, w - sw).round()
            } else {
                ((sw - w) / 2.0).floor()
            };
            let y = top_f
                + if h > ch {
                    -pan_y.clamp(0.0, h - ch).round()
                } else {
                    ((ch - h) / 2.0).floor()
                };
            PresentRect {
                x,
                y,
                w,
                h,
                integer_scale: false,
                sharpen: 0.0,
            }
        }
        DisplayScaleMode::Stretch => {
            let exact_1x = (sw - vw).abs() < 0.5 && (ch - vh).abs() < 0.5;
            let downscaled = sw < vw * 0.99 || ch < vh * 0.99;
            PresentRect {
                x: 0.0,
                y: top_f,
                w: sw,
                h: ch,
                integer_scale: exact_1x,
                sharpen: if downscaled { 0.34 } else { 0.0 },
            }
        }
    }
}

/// Strength of the contrast-adaptive sharpen applied when the picture is shown 1:1 or magnified.
const CAS_STRENGTH: f32 = 0.40;

/// Returns `(cas_strength, catmull_upscale)` for the shader.
///
/// Downscaling keeps its own area filter plus `PresentRect::sharpen`. Whole-number magnification uses the
/// nearest sampler and must stay pixel exact, so it gets neither CAS nor the bicubic kernel.
fn resample_params(rect: &PresentRect, texels_per_px: f32) -> (f32, f32) {
    if texels_per_px > 1.05 {
        return (0.0, 0.0);
    }
    let magnified = texels_per_px < 0.99;
    if magnified && rect.integer_scale {
        return (0.0, 0.0);
    }
    (CAS_STRENGTH, if magnified { 1.0 } else { 0.0 })
}

/// Returns `(matched, exact_integer_upscale)` where `matched` is `true` when `(a_w, a_h)` and
/// `(b_w, b_h)` are equal or exact integer multiples of each other in either direction (allowing
/// up to `16px * k` codec macroblock alignment tolerance with `<= 1.2%` aspect-ratio deviation).
/// `exact_integer_upscale` is `true` only when `a == k * b` (`k >= 1`) with zero rounding error,
/// allowing pixel-exact nearest-neighbor sampling.
pub fn is_matching_or_integer_multiple_dims(
    a_w: u32,
    a_h: u32,
    b_w: u32,
    b_h: u32,
) -> (bool, bool) {
    if a_w == 0 || a_h == 0 || b_w == 0 || b_h == 0 {
        return (false, false);
    }
    if a_w >= b_w && a_h >= b_h && a_w % b_w == 0 && a_h % b_h == 0 && a_w / b_w == a_h / b_h {
        return (true, true);
    }
    if b_w >= a_w && b_h >= a_h && b_w % a_w == 0 && b_h % a_h == 0 && b_w / a_w == b_h / a_h {
        return (true, false);
    }
    let aw = f64::from(a_w);
    let ah = f64::from(a_h);
    let bw = f64::from(b_w);
    let bh = f64::from(b_h);
    let aspect_a = aw / ah;
    let aspect_b = bw / bh;
    let aspect_rel_diff = (aspect_a - aspect_b).abs() / aspect_a.max(aspect_b);
    if aspect_rel_diff > 0.012 {
        return (false, false);
    }
    if aw >= bw * 0.98 && ah >= bh * 0.98 {
        let k = ((aw / bw + ah / bh) * 0.5).round();
        if k >= 1.0 {
            let tol = 16.0 * k;
            if (aw - bw * k).abs() <= tol && (ah - bh * k).abs() <= tol {
                return (true, false);
            }
        }
    }
    if bw >= aw * 0.98 && bh >= ah * 0.98 {
        let k = ((bw / aw + bh / ah) * 0.5).round();
        if k >= 1.0 {
            let tol = 16.0 * k;
            if (bw - aw * k).abs() <= tol && (bh - ah * k).abs() <= tol {
                return (true, false);
            }
        }
    }
    (false, false)
}

/// Decides whether fullscreen mode should fill the entire monitor `(0, 0, surf_w, surf_h)`
/// (`should_fill = true`) or preserve the remote aspect ratio (`should_fill = false`).
///
/// Returns `(should_fill, exact_integer_upscale)`.
pub fn fullscreen_should_fill_screen(
    surf_w: u32,
    surf_h: u32,
    vid_w: u32,
    vid_h: u32,
    dpi_scale: f64,
) -> (bool, bool) {
    let (phys_match, exact_up) = is_matching_or_integer_multiple_dims(surf_w, surf_h, vid_w, vid_h);
    if phys_match {
        return (true, exact_up);
    }
    if dpi_scale.is_finite() && dpi_scale > 1.01 {
        let log_w = (f64::from(surf_w) / dpi_scale).round().max(1.0) as u32;
        let log_h = (f64::from(surf_h) / dpi_scale).round().max(1.0) as u32;
        if is_matching_or_integer_multiple_dims(log_w, log_h, vid_w, vid_h).0 {
            return (true, false);
        }
        let scaled_vw = (f64::from(vid_w) * dpi_scale).round().max(1.0) as u32;
        let scaled_vh = (f64::from(vid_h) * dpi_scale).round().max(1.0) as u32;
        if is_matching_or_integer_multiple_dims(surf_w, surf_h, scaled_vw, scaled_vh).0 {
            return (true, false);
        }
    }
    (false, false)
}

/// Computes the destination rectangle for either windowed or fullscreen presentation.
///
/// In fullscreen (when `fullscreen_scale_override` is `None`), if the remote resolution equals the
/// local monitor resolution or is an integer multiple (physically or under local DPI scaling), the
/// remote desktop fills the entire screen `(0, 0, surf_w, surf_h)`; otherwise the remote aspect
/// ratio is strictly preserved with centered black letterbox/pillarbox bars.
#[allow(clippy::too_many_arguments)]
fn compute_present_rect_for_viewport(
    surf_w: u32,
    surf_h: u32,
    top_inset: u32,
    vid_w: u32,
    vid_h: u32,
    scale_mode: DisplayScaleMode,
    is_fullscreen: bool,
    fullscreen_scale_override: Option<DisplayScaleMode>,
    dpi_scale: f64,
    pan_x: f64,
    pan_y: f64,
) -> PresentRect {
    if is_fullscreen {
        if let Some(override_mode) = fullscreen_scale_override {
            return compute_present_rect_with_scale(
                surf_w,
                surf_h,
                0,
                vid_w,
                vid_h,
                override_mode,
                pan_x,
                pan_y,
            );
        }
        let (should_fill, exact_integer_upscale) =
            fullscreen_should_fill_screen(surf_w, surf_h, vid_w, vid_h, dpi_scale);
        if should_fill {
            let sw = f64::from(surf_w.max(1));
            let sh = f64::from(surf_h.max(1));
            let vw = f64::from(vid_w.max(1));
            let vh = f64::from(vid_h.max(1));
            let downscaled = sw < vw * 0.99 || sh < vh * 0.99;
            return PresentRect {
                x: 0.0,
                y: 0.0,
                w: sw,
                h: sh,
                integer_scale: exact_integer_upscale,
                sharpen: if downscaled { 0.32 } else { 0.0 },
            };
        }
        return fit_present_rect(surf_w, surf_h, vid_w, vid_h);
    }
    compute_present_rect_with_scale(
        surf_w, surf_h, top_inset, vid_w, vid_h, scale_mode, pan_x, pan_y,
    )
}

/// `AETHER_CHROMA_SITING=auto|center|left` debug override for field diagnosis.
/// `auto` (or any other value) uses the encoder's measured/known siting.
fn chroma_siting_env_override() -> Option<ChromaSiting> {
    static OVERRIDE: OnceLock<Option<ChromaSiting>> = OnceLock::new();
    *OVERRIDE.get_or_init(|| {
        let raw = std::env::var("AETHER_CHROMA_SITING").ok()?;
        match raw.trim().to_ascii_lowercase().as_str() {
            "left" => Some(ChromaSiting::Left),
            "center" => Some(ChromaSiting::Center),
            _ => None,
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_present_uniforms_for_viewport(
    surf_w: u32,
    surf_h: u32,
    top_inset: u32,
    vid_w: u32,
    vid_h: u32,
    chroma: ChromaMode,
    bt709: bool,
    chroma_siting: ChromaSiting,
    scale_mode: DisplayScaleMode,
    is_fullscreen: bool,
    fullscreen_scale_override: Option<DisplayScaleMode>,
    dpi_scale: f64,
    pan_x: f64,
    pan_y: f64,
) -> (PresentUniforms, PresentRect) {
    let rect = compute_present_rect_for_viewport(
        surf_w,
        surf_h,
        top_inset,
        vid_w,
        vid_h,
        scale_mode,
        is_fullscreen,
        fullscreen_scale_override,
        dpi_scale,
        pan_x,
        pan_y,
    );
    let sw = f64::from(surf_w.max(1));
    let sh = f64::from(surf_h.max(1));
    let color_mode = match (chroma, bt709) {
        (ChromaMode::I420, false) => 0,
        (ChromaMode::I420, true) => 1,
        (ChromaMode::Yuv444, _) => 2,
        (ChromaMode::Nv12, false) => 3,
        (ChromaMode::Nv12, true) => 4,
    };
    let texels_x = (f64::from(vid_w.max(1)) / rect.w.max(1.0)) as f32;
    let texels_y = (f64::from(vid_h.max(1)) / rect.h.max(1.0)) as f32;
    let (cas_strength, catmull_upscale) = resample_params(&rect, texels_x.max(texels_y));
    let effective_siting = match chroma_siting_env_override() {
        Some(override_siting) => override_siting,
        None => chroma_siting,
    };
    // 4:4:4 has no subsampled chroma; otherwise only a measured/forced LEFT shifts sampling.
    // UNKNOWN and CENTER both keep the historical center-sited behavior (offset 0).
    let chroma_offset_x = if chroma != ChromaMode::Yuv444 && effective_siting == ChromaSiting::Left {
        0.25
    } else {
        0.0
    };
    let uniforms = PresentUniforms {
        color_mode,
        _pad0: 0,
        origin_x: (rect.x / sw) as f32,
        origin_y: (rect.y / sh) as f32,
        size_x: (rect.w / sw) as f32,
        size_y: (rect.h / sh) as f32,
        sharpen: rect.sharpen,
        texels_per_px_x: texels_x,
        texels_per_px_y: texels_y,
        cas_strength,
        catmull_upscale,
        chroma_offset_x,
    };
    (uniforms, rect)
}

#[derive(Clone, Debug)]
struct CachedRemoteCursor {
    rgba: Vec<u8>,
    width: u16,
    height: u16,
    hotspot_x: u16,
    hotspot_y: u16,
}

/// Bounded LRU cursor-shape cache synchronized with the Host's `CURSOR_SHAPE_CACHE_CAPACITY` (128)
/// `VecDeque`. Never wipes the whole table (`.clear()` previously deleted `IDC_ARROW`/`IDC_IBEAM`
/// after 32 animated Windows 11 busy-spinner frames, causing subsequent `CursorShapeSelect`
/// messages to miss permanently and freeze the cursor on the blue waiting circle!).
struct LruCursorShapeCache {
    capacity: usize,
    order: std::collections::VecDeque<[u8; 32]>,
    entries: HashMap<[u8; 32], CachedRemoteCursor>,
}

impl LruCursorShapeCache {
    fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(8);
        Self {
            capacity: cap,
            order: std::collections::VecDeque::with_capacity(cap),
            entries: HashMap::with_capacity(cap),
        }
    }

    /// Inserts or updates `hash`, promoting it to MRU and returning any evicted oldest hash.
    fn insert(&mut self, hash: [u8; 32], entry: CachedRemoteCursor) -> Option<[u8; 32]> {
        if let Some(pos) = self.order.iter().position(|h| *h == hash) {
            self.order.remove(pos);
            self.order.push_back(hash);
            self.entries.insert(hash, entry);
            return None;
        }
        let mut evicted = None;
        if self.order.len() >= self.capacity {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
                evicted = Some(old);
            }
        }
        self.order.push_back(hash);
        self.entries.insert(hash, entry);
        evicted
    }

    /// Looks up `hash` and promotes it to MRU (matching the Host's `known_shapes` promotion!).
    fn select(&mut self, hash: &[u8; 32]) -> Option<CachedRemoteCursor> {
        let entry = self.entries.get(hash).cloned()?;
        if let Some(pos) = self.order.iter().position(|h| h == hash) {
            self.order.remove(pos);
            self.order.push_back(*hash);
        }
        Some(entry)
    }
}

const MAX_REMOTE_CURSOR_DIM: u16 = 256;

fn has_visible_cursor_pixels(rgba: &[u8], width: u16, height: u16) -> bool {
    if width == 0 || height == 0 || width > MAX_REMOTE_CURSOR_DIM || height > MAX_REMOTE_CURSOR_DIM
    {
        return false;
    }
    let expected = usize::from(width)
        .saturating_mul(usize::from(height))
        .saturating_mul(4);
    rgba.len() == expected && rgba.chunks_exact(4).any(|px| px[3] >= 16)
}

fn cursor_canvas_side(gw: u16, gh: u16) -> u16 {
    gw.max(gh).max(1).div_ceil(32).clamp(1, 4) * 32
}

fn scaled_cursor_dims(src: &CachedRemoteCursor, rendered_vid_h: f32, host_h: u32) -> (u16, u16) {
    let raw_scale = (rendered_vid_h / (host_h.max(1) as f32)).clamp(0.20, 2.0);
    let max_src = f32::from(src.width.max(src.height).max(1));
    let cap_scale = if max_src * raw_scale > 128.0 {
        128.0 / max_src
    } else {
        raw_scale
    };
    if (cap_scale - 1.0).abs() < 0.06 && src.width <= 128 && src.height <= 128 {
        return (src.width.max(1), src.height.max(1));
    }
    let dw = ((f32::from(src.width.max(1)) * cap_scale).round() as usize).clamp(12, 128) as u16;
    let dh = ((f32::from(src.height.max(1)) * cap_scale).round() as usize).clamp(12, 128) as u16;
    (dw, dh)
}

/// Resamples an RGBA cursor bitmap proportionally to `(rendered_viewport_height / remote_desktop_height)`
/// using bilinear filtering and pads the glyph into a standard 32-multiple square transparent canvas
/// (`32x32`, `64x64`, `96x96`, or `128x128`) so Windows WDDM cursor planes, GDI 1-bpp `WORD`-aligned
/// `hbmMask` scanlines, and Windows 11 Custom Pointer compositors always display it cleanly.
fn scale_cursor_proportional(
    src: &CachedRemoteCursor,
    rendered_vid_h: f32,
    host_h: u32,
) -> (Vec<u8>, u16, u16, u16, u16) {
    let sw = usize::from(src.width.max(1));
    let sh = usize::from(src.height.max(1));
    let (gw_u16, gh_u16) = scaled_cursor_dims(src, rendered_vid_h, host_h);
    let gw = usize::from(gw_u16);
    let gh = usize::from(gh_u16);
    let canvas_u16 = cursor_canvas_side(gw_u16, gh_u16);
    let canvas = usize::from(canvas_u16);

    let mut dst = vec![0u8; canvas * canvas * 4];
    if gw == sw && gh == sh {
        for y in 0..gh {
            let src_row_start = y * sw * 4;
            let src_row_end = (src_row_start + gw * 4).min(src.rgba.len());
            if src_row_start < src_row_end {
                let dst_row_start = y * canvas * 4;
                let copy_len = src_row_end - src_row_start;
                dst[dst_row_start..dst_row_start + copy_len]
                    .copy_from_slice(&src.rgba[src_row_start..src_row_end]);
            }
        }
        let hx = src.hotspot_x.min(gw_u16.saturating_sub(1));
        let hy = src.hotspot_y.min(gh_u16.saturating_sub(1));
        return (dst, canvas_u16, canvas_u16, hx, hy);
    }

    for dy in 0..gh {
        let fy = ((dy as f32 + 0.5) * (sh as f32) / (gh as f32) - 0.5).clamp(0.0, (sh - 1) as f32);
        let y0 = fy.floor() as usize;
        let y1 = (y0 + 1).min(sh - 1);
        let wy = fy - (y0 as f32);

        for dx in 0..gw {
            let fx =
                ((dx as f32 + 0.5) * (sw as f32) / (gw as f32) - 0.5).clamp(0.0, (sw - 1) as f32);
            let x0 = fx.floor() as usize;
            let x1 = (x0 + 1).min(sw - 1);
            let wx = fx - (x0 as f32);

            let idx00 = (y0 * sw + x0) * 4;
            let idx10 = (y0 * sw + x1) * 4;
            let idx01 = (y1 * sw + x0) * 4;
            let idx11 = (y1 * sw + x1) * 4;
            let out_idx = (dy * canvas + dx) * 4;

            for c in 0..4 {
                let p00 = f32::from(src.rgba.get(idx00 + c).copied().unwrap_or(0));
                let p10 = f32::from(src.rgba.get(idx10 + c).copied().unwrap_or(0));
                let p01 = f32::from(src.rgba.get(idx01 + c).copied().unwrap_or(0));
                let p11 = f32::from(src.rgba.get(idx11 + c).copied().unwrap_or(0));
                let top = p00 + (p10 - p00) * wx;
                let bot = p01 + (p11 - p01) * wx;
                dst[out_idx + c] = (top + (bot - top) * wy).round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    let hx = ((f32::from(src.hotspot_x) * (gw as f32) / (sw as f32)).round() as u16)
        .min(gw_u16.saturating_sub(1));
    let hy = ((f32::from(src.hotspot_y) * (gh as f32) / (sh as f32)).round() as u16)
        .min(gh_u16.saturating_sub(1));

    (dst, canvas_u16, canvas_u16, hx, hy)
}

#[derive(Debug, Clone, Copy)]
struct FabDragState {
    press_pos: PhysicalPosition<f64>,
    start_fab_x: f64,
    start_fab_y: f64,
    moved: bool,
}

struct ViewportApp {
    window_title_prefix: String,
    initial_w: u32,
    initial_h: u32,
    scale_mode: DisplayScaleMode,
    gpu: Option<GpuVideoState>,
    latest_frame: Option<LatestFrameQueue>,
    input_tx: UnboundedSender<InputEvent>,
    file_drop_tx: Option<UnboundedSender<DroppedFileBatch>>,
    surface_size_tx: Option<UnboundedSender<(u32, u32)>>,
    action_tx: Option<UnboundedSender<ViewportAction>>,
    last_norm_pos: (u16, u16),
    last_cursor_pos: Option<PhysicalPosition<f64>>,
    cached_cursor: Option<([u8; 32], CachedRemoteCursor)>,
    cursor_shape_cache: LruCursorShapeCache,
    #[cfg(not(target_os = "windows"))]
    hw_cursor_cache: HashMap<([u8; 32], u16, u16), CustomCursor>,
    #[cfg(target_os = "windows")]
    win32_cursor_cache: HashMap<([u8; 32], u16, u16), win32_viewport::Win32CustomCursor>,
    #[cfg(target_os = "windows")]
    active_win32_cursor: Option<win32_viewport::Win32CustomCursor>,
    hw_cursor_order: std::collections::VecDeque<([u8; 32], u16, u16)>,
    last_applied_cursor_key: Option<([u8; 32], u16, u16)>,
    last_applied_native_icon: Option<CursorIcon>,
    prefer_native_system_cursor: bool,
    force_cursor_visible: bool,
    logged_raw_remote_vis: Option<bool>,
    last_cursor_refresh_req_at: Option<Instant>,
    /// Whether the local pointer is over the remote picture (not the letterbox bars or outside).
    cursor_in_video: bool,
    /// Whether the local pointer is hovering over the Viewer's own foreground UI (toolbar/popover/files),
    /// where the local default arrow must always remain visible above the overlay surface.
    cursor_over_ui: bool,
    remote_cursor_visible: bool,
    local_cursor_hidden: bool,
    window_focused: bool,
    window_minimized: bool,
    /// Last `(active_session_id, terminal_overlay_active)` reported via `ViewportAction`.
    last_terminal_overlay_session: Option<(u64, bool)>,
    /// Bit per `MouseButtonKind` for presses that were forwarded to the Host.
    forwarded_buttons: u8,
    /// Keys `(scan_code, extended)` whose press was forwarded and not yet released.
    held_keys: Vec<(u16, bool)>,
    modifiers: ModifiersState,
    /// Pointer-lock game mode toggled by `Ctrl+Alt+Shift+Z`.
    relative_mouse: bool,
    /// On macOS, maps `Command (Super) <-> Control` when controlling Windows/Linux hosts (`Ctrl+Alt+M` toggles).
    #[cfg(not(target_os = "windows"))]
    mac_swap_cmd_ctrl: bool,
    /// Set once the user confirms disconnect so a follow-up close exits immediately.
    disconnecting: bool,
    /// Tracks recent empty-titlebar click `(time, client_pos, window_outer_pos)` for double-click maximize.
    last_titlebar_click: Option<(Instant, PhysicalPosition<f64>, Option<PhysicalPosition<i32>>)>,
    /// Tracks active press/drag on the fullscreen floating "控制" capsule.
    fab_drag: Option<FabDragState>,
    /// Optional event-loop proxy used by the disconnect failsafe exit timer.
    proxy: Option<ViewportProxy>,
    /// Buffers any initial `UpdateToolbarState` event that arrives before `resumed()` builds `gpu`.
    pending_toolbar_event: Option<ViewportEvent>,
    /// Buffers any initial `UpdateSessionTabs` event that arrives before `resumed()` builds `gpu`.
    pending_session_tabs_event: Option<ViewportEvent>,
    /// Buffers early `UpdateHostTerminalShells` events arriving before `resumed()` builds `gpu`.
    pending_host_shells_events: Vec<ViewportEvent>,
    /// Fractional wheel-delta accumulators (in Win32 `WHEEL_DELTA = 120` units) so high-rate
    /// precision trackpad / smooth-wheel `PixelDelta` events never truncate sub-unit motion.
    wheel_accum_x: f64,
    wheel_accum_y: f64,
    /// Late-bound UI-thread fast path for absolute mouse moves (see [`FastMoveSlot`]).
    fast_move: FastMoveSlot,
}

/// Converts a `winit` [`MouseScrollDelta`] into Win32 `WHEEL_DELTA` (120 per notch) units while
/// preserving fractional remainders across consecutive precision-trackpad / smooth-wheel events.
fn accumulate_wheel_delta(
    delta: MouseScrollDelta,
    scale_factor: f64,
    accum_x: &mut f64,
    accum_y: &mut f64,
) -> (i16, i16) {
    let sf = scale_factor.max(0.5);
    match delta {
        MouseScrollDelta::LineDelta(lx, ly) => {
            *accum_x += f64::from(lx) * 120.0;
            *accum_y += f64::from(ly) * 120.0;
        }
        MouseScrollDelta::PixelDelta(px) => {
            // ~40 logical px equals one 120-unit Win32 wheel notch (~3.0 wheel units / logical px).
            *accum_x += (px.x / sf) * 3.0;
            *accum_y += (px.y / sf) * 3.0;
        }
    }
    let ix = accum_x
        .trunc()
        .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
    let iy = accum_y
        .trunc()
        .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
    *accum_x -= f64::from(ix);
    *accum_y -= f64::from(iy);
    (ix, iy)
}

fn compute_resize_direction(
    px: f64,
    py: f64,
    w: f64,
    h: f64,
    ui_scale: f32,
) -> Option<ResizeDirection> {
    if w <= 16.0 || h <= 16.0 {
        return None;
    }
    let s = f64::from(ui_scale.clamp(1.0, 2.25));
    let b = (5.0 * s).round().max(4.0);
    let top_b = (4.0 * s).round().max(3.0);
    let c = (10.0 * s).round().max(8.0);
    let on_left = px < b;
    let on_right = px >= w - b;
    let on_top = py < top_b;
    let on_bottom = py >= h - b;
    if (on_top && px < c) || (on_left && py < c) {
        Some(ResizeDirection::NorthWest)
    } else if (on_top && px >= w - c) || (on_right && py < c) {
        Some(ResizeDirection::NorthEast)
    } else if (on_bottom && px < c) || (on_left && py >= h - c) {
        Some(ResizeDirection::SouthWest)
    } else if (on_bottom && px >= w - c) || (on_right && py >= h - c) {
        Some(ResizeDirection::SouthEast)
    } else if on_left {
        Some(ResizeDirection::West)
    } else if on_right {
        Some(ResizeDirection::East)
    } else if on_top {
        Some(ResizeDirection::North)
    } else if on_bottom {
        Some(ResizeDirection::South)
    } else {
        None
    }
}

fn resize_cursor_icon(dir: ResizeDirection) -> CursorIcon {
    match dir {
        ResizeDirection::North | ResizeDirection::South => CursorIcon::NsResize,
        ResizeDirection::East | ResizeDirection::West => CursorIcon::EwResize,
        ResizeDirection::NorthWest | ResizeDirection::SouthEast => CursorIcon::NwseResize,
        ResizeDirection::NorthEast | ResizeDirection::SouthWest => CursorIcon::NeswResize,
    }
}

fn derive_peer_label(title_prefix: &str) -> String {
    if let Some((_, rhs)) = title_prefix.split_once(" - ") {
        let trimmed = rhs.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "远程桌面".to_string()
}

fn system_cursor_kind_to_winit(kind: aether_proto::SystemCursorKind) -> CursorIcon {
    use aether_proto::SystemCursorKind as K;
    match kind {
        K::Default => CursorIcon::Default,
        K::Text => CursorIcon::Text,
        K::Pointer => CursorIcon::Pointer,
        K::Wait => CursorIcon::Wait,
        K::Progress => CursorIcon::Progress,
        K::Crosshair => CursorIcon::Crosshair,
        K::NsResize => CursorIcon::NsResize,
        K::EwResize => CursorIcon::EwResize,
        K::NwseResize => CursorIcon::NwseResize,
        K::NeswResize => CursorIcon::NeswResize,
        K::Move => CursorIcon::Move,
        K::NotAllowed => CursorIcon::NotAllowed,
        K::Help => CursorIcon::Help,
        K::UpArrow => CursorIcon::NResize,
    }
}

fn button_bit(kind: MouseButtonKind) -> u8 {
    match kind {
        MouseButtonKind::Left => 1 << 0,
        MouseButtonKind::Right => 1 << 1,
        MouseButtonKind::Middle => 1 << 2,
        MouseButtonKind::Back => 1 << 3,
        MouseButtonKind::Forward => 1 << 4,
    }
}

impl ViewportApp {
    /// Toggles pointer-lock relative mouse mode (`Ctrl+Alt+Shift+Z`).
    fn set_relative_mouse(&mut self, event_loop: &ActiveEventLoop, enabled: bool) {
        self.relative_mouse = enabled;
        self.release_forwarded_input();
        if let Some(gpu) = &self.gpu {
            let window = &gpu.window;
            if enabled {
                let _ = window.set_cursor_grab(winit::window::CursorGrabMode::Confined);
                window.set_cursor_visible(false);
                #[cfg(target_os = "windows")]
                win32_viewport::set_client_cursor_hidden(window);
                let size = window.inner_size();
                let _ = window.set_cursor_position(PhysicalPosition::new(
                    f64::from(size.width) / 2.0,
                    f64::from(size.height) / 2.0,
                ));
            } else {
                let _ = window.set_cursor_grab(winit::window::CursorGrabMode::None);
                #[cfg(target_os = "windows")]
                win32_viewport::set_client_cursor_native(window);
                window.set_cursor_visible(true);
            }
        }
        #[cfg(target_os = "windows")]
        if enabled {
            self.active_win32_cursor = None;
        }
        if enabled {
            self.local_cursor_hidden = true;
            self.last_applied_native_icon = None;
        } else {
            self.local_cursor_hidden = false;
            self.last_applied_cursor_key = None;
            self.last_applied_native_icon = None;
            self.apply_scaled_cursor(event_loop);
        }
    }

    /// Opens the viewport at the Host's aspect ratio so there are no black bars.
    ///
    /// The window is a whole-number multiple (1x, 2x, ...) of the Host desktop in physical pixels,
    /// picking the largest multiple up to the local DPI scale that fits the monitor, so the picture is
    /// drawn pixel-exact and text stays sharp. A Host desktop larger than the local monitor is shrunk
    /// to fit; with the `Auto` stream resolution the Host then streams at exactly the window size.
    fn initial_window_layout(
        &self,
        event_loop: &ActiveEventLoop,
    ) -> (PhysicalSize<u32>, Option<PhysicalPosition<i32>>) {
        let fallback = PhysicalSize::new(1280, 720 + overlay::TOP_BAR_LOGICAL_H);
        let Some(monitor) = event_loop
            .primary_monitor()
            .or_else(|| event_loop.available_monitors().next())
        else {
            return (fallback, None);
        };
        let mon = monitor.size();
        if mon.width == 0 || mon.height == 0 || self.initial_w < 2 || self.initial_h < 2 {
            return (fallback, None);
        }
        let host_w = f64::from(self.initial_w);
        let host_h = f64::from(self.initial_h);
        let ui_scale = monitor.scale_factor().clamp(1.0, 2.25) as f32;
        let top_px = overlay::top_bar_height_px(ui_scale);
        // Leave clear margin for the fused top header bar and Windows taskbar.
        let max_w = f64::from(mon.width) * 0.88;
        let max_h = (f64::from(mon.height) * 0.84 - f64::from(top_px)).max(180.0);

        let mut k = monitor.scale_factor().max(1.0).floor();
        while k > 1.0 && (host_w * k > max_w || host_h * k > max_h) {
            k -= 1.0;
        }
        let fit = if host_w * k <= max_w && host_h * k <= max_h {
            k
        } else {
            (max_w / host_w).min(max_h / host_h)
        };
        let vid_w = (host_w * fit).round().max(320.0).min(f64::from(mon.width)) as u32;
        let vid_h = (host_h * fit)
            .round()
            .max(180.0)
            .min(f64::from(mon.height.saturating_sub(top_px).max(180))) as u32;
        let win_w = vid_w;
        let win_h = (vid_h + top_px).min(mon.height);
        let mon_pos = monitor.position();
        let centered_x = mon_pos.x + ((mon.width as i32 - win_w as i32).max(0) / 2);
        let centered_y = mon_pos.y + ((mon.height as i32 - win_h as i32).max(0) / 2);
        (
            PhysicalSize::new(win_w, win_h),
            Some(PhysicalPosition::new(centered_x, centered_y)),
        )
    }

    fn resize_direction_at(&self, pos: PhysicalPosition<f64>) -> Option<ResizeDirection> {
        if self.relative_mouse {
            return None;
        }
        let gpu = self.gpu.as_ref()?;
        if gpu.overlay_state.confirm_disconnect_open
            || gpu.window.is_maximized()
            || gpu.window.fullscreen().is_some()
        {
            return None;
        }
        // Never let the window's right-edge resize zone steal clicks/drags on the terminal scrollbar.
        if let Some(term) = gpu.active_terminal() {
            if term.is_dragging_scrollbar() {
                return None;
            }
            let cy = pos.y - f64::from(gpu.top_bar_px());
            if cy >= 0.0 && term.is_over_scrollbar(pos.x, cy) {
                return None;
            }
        }
        compute_resize_direction(
            pos.x,
            pos.y,
            f64::from(gpu.surface_width()),
            f64::from(gpu.surface_height()),
            gpu.ui_scale(),
        )
    }

    fn report_surface_size(&self, size: PhysicalSize<u32>) {
        if size.width == 0 || size.height == 0 {
            return;
        }
        let top_px = self.gpu.as_ref().map_or_else(
            || overlay::top_bar_height_px(1.0),
            GpuVideoState::top_bar_px,
        );
        let canvas_h = size.height.saturating_sub(top_px).max(2);
        if let Some(tx) = &self.surface_size_tx {
            let _ = tx.send((size.width, canvas_h));
        }
    }

    fn toggle_fullscreen(&mut self) {
        self.fab_drag = None;
        let mut live_sz = None;
        if let Some(gpu) = &mut self.gpu {
            let next_fs = gpu.window.fullscreen().is_none();
            #[cfg(target_os = "windows")]
            win32_viewport::set_window_fullscreen_state(&gpu.window, next_fs);
            if next_fs {
                gpu.window.set_fullscreen(Some(Fullscreen::Borderless(None)));
            } else {
                gpu.window.set_fullscreen(None);
            }
            gpu.overlay_state.is_fullscreen = next_fs;
            gpu.overlay_state.is_maximized = gpu.window.is_maximized();
            gpu.overlay_state.fullscreen_fab_dragging = false;
            gpu.overlay_state.open_popover = None;
            gpu.overlay_state.hover_pos = None;
            gpu.overlay_state.dirty = true;
            gpu.fullscreen_scale_override = None;
            gpu.pan_x = 0.0;
            gpu.pan_y = 0.0;
            gpu.refresh_uniforms();
            gpu.render_current();
            live_sz = Some(gpu.live_client_size());
        }
        if let Some(sz) = live_sz {
            self.report_surface_size(sz);
        }
    }

    fn open_disconnect_confirm(&mut self, event_loop: &ActiveEventLoop, all_sessions: bool) {
        self.release_forwarded_input();
        if self.relative_mouse {
            self.set_relative_mouse(event_loop, false);
        }
        #[cfg(target_os = "windows")]
        win_ll_hook::set_modal_open(true);
        self.show_local_default_cursor();
        if let Some(gpu) = &mut self.gpu {
            gpu.overlay_state.relative_mouse = false;
            gpu.overlay_state.open_popover = None;
            gpu.overlay_state.confirm_disconnect_all =
                all_sessions || gpu.overlay_state.sessions.len() <= 1;
            gpu.overlay_state.confirm_disconnect_open = true;
            gpu.overlay_state.dirty = true;
            gpu.render_current();
        }
    }

    fn confirm_disconnect_now(&mut self, event_loop: &ActiveEventLoop) {
        let disconnect_current_only = self
            .gpu
            .as_ref()
            .is_some_and(|g| g.overlay_state.sessions.len() > 1 && !g.overlay_state.confirm_disconnect_all);
        if disconnect_current_only {
            if let Some(gpu) = &mut self.gpu {
                gpu.overlay_state.confirm_disconnect_open = false;
                gpu.overlay_state.dirty = true;
                gpu.render_current();
            }
            self.sync_terminal_input_mode(event_loop);
            self.release_forwarded_input();
            if let Some(tx) = &self.action_tx {
                let _ = tx.send(ViewportAction::DisconnectCurrentSession);
            }
            return;
        }
        if self.disconnecting {
            event_loop.exit();
            return;
        }
        self.disconnecting = true;
        #[cfg(target_os = "windows")]
        win_ll_hook::uninstall();
        if let Some(gpu) = &mut self.gpu {
            gpu.close_all_terminals();
        }
        self.release_forwarded_input();
        let sent = self
            .action_tx
            .as_ref()
            .is_some_and(|tx| tx.send(ViewportAction::Disconnect).is_ok());
        if !sent {
            event_loop.exit();
            return;
        }
        if let Some(proxy) = self.proxy.clone() {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(280));
                let _ = proxy.send_event(ViewportEvent::CloseSession);
            });
        } else {
            event_loop.exit();
        }
    }
    /// Sends releases for every forwarded button and key, e.g. when the window loses focus
    /// mid-press, so nothing stays held down on the Host.
    fn release_forwarded_input(&mut self) {
        let (nx, ny) = self.last_norm_pos;
        for kind in [
            MouseButtonKind::Left,
            MouseButtonKind::Right,
            MouseButtonKind::Middle,
            MouseButtonKind::Back,
            MouseButtonKind::Forward,
        ] {
            if self.forwarded_buttons & button_bit(kind) != 0 {
                let _ = self.input_tx.send(InputEvent::MouseButton {
                    button: kind,
                    pressed: false,
                    norm_x: nx,
                    norm_y: ny,
                });
            }
        }
        self.forwarded_buttons = 0;
        for (scan_code, extended) in std::mem::take(&mut self.held_keys) {
            let _ = self.input_tx.send(InputEvent::KeyScanCode {
                scan_code,
                extended,
                pressed: false,
            });
        }
    }

    fn apply_native_cursor_icon(&mut self, icon: CursorIcon) {
        self.last_applied_cursor_key = None;
        let leaving_custom = {
            #[cfg(target_os = "windows")]
            {
                self.active_win32_cursor.is_some()
            }
            #[cfg(not(target_os = "windows"))]
            {
                false
            }
        };
        let need_apply =
            self.local_cursor_hidden || leaving_custom || self.last_applied_native_icon != Some(icon);
        if let Some(gpu) = &self.gpu {
            #[cfg(target_os = "windows")]
            win32_viewport::set_client_cursor_native(&gpu.window);
            if self.local_cursor_hidden || need_apply {
                gpu.window.set_cursor_visible(true);
            }
            if need_apply {
                gpu.window.set_cursor(icon);
            }
        }
        #[cfg(target_os = "windows")]
        {
            self.active_win32_cursor = None;
        }
        self.local_cursor_hidden = false;
        self.last_applied_native_icon = Some(icon);
    }

    fn show_local_default_cursor(&mut self) {
        self.apply_native_cursor_icon(CursorIcon::Default);
    }

    fn sync_terminal_input_mode(&mut self, event_loop: &ActiveEventLoop) {
        let (active_sid, term_active) = self
            .gpu
            .as_ref()
            .map_or((0, false), |g| (g.active_session_id, g.active_terminal_id.is_some()));
        if self.last_terminal_overlay_session != Some((active_sid, term_active)) {
            self.last_terminal_overlay_session = Some((active_sid, term_active));
            if let Some(tx) = &self.action_tx {
                let _ = tx.send(ViewportAction::TerminalOverlayActive(term_active));
            }
        }
        #[cfg(target_os = "windows")]
        {
            let modal_open = self
                .gpu
                .as_ref()
                .is_some_and(|g| g.overlay_state.confirm_disconnect_open);
            win_ll_hook::set_modal_open(modal_open || term_active);
        }
        if let Some(gpu) = &self.gpu {
            gpu.window.set_ime_allowed(term_active);
        }
        if term_active {
            self.release_forwarded_input();
            if self.relative_mouse {
                self.set_relative_mouse(event_loop, false);
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.relative_mouse = false;
                    gpu.overlay_state.dirty = true;
                }
            }
            self.cursor_in_video = false;
            self.show_local_default_cursor();
        } else {
            self.sync_cursor_inside_video(event_loop);
        }
    }

    fn apply_terminal_ui_outcome(
        &mut self,
        event_loop: &ActiveEventLoop,
        outcome: terminal_win::TerminalUiOutcome,
    ) {
        match outcome {
            terminal_win::TerminalUiOutcome::None => {}
            terminal_win::TerminalUiOutcome::Redraw => {
                if let Some(gpu) = &self.gpu {
                    gpu.window.request_redraw();
                }
            }
            terminal_win::TerminalUiOutcome::CloseThis => {
                if let Some(gpu) = &mut self.gpu {
                    if let Some(tid) = gpu.active_terminal_id {
                        gpu.close_terminal(tid);
                    }
                }
                self.sync_terminal_input_mode(event_loop);
                if let Some(gpu) = &mut self.gpu {
                    gpu.render_current();
                }
            }
            terminal_win::TerminalUiOutcome::BackToDesktop => {
                if let Some(gpu) = &mut self.gpu {
                    if gpu.overlay_state.open_popover == Some(overlay::OverlayPopover::TerminalFont)
                    {
                        gpu.overlay_state.open_popover = None;
                    }
                    gpu.set_active_terminal(None);
                }
                self.sync_terminal_input_mode(event_loop);
                if let Some(gpu) = &self.gpu {
                    gpu.window.request_redraw();
                }
            }
            terminal_win::TerminalUiOutcome::ToggleFontPopover => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = if gpu.overlay_state.open_popover
                        == Some(overlay::OverlayPopover::TerminalFont)
                    {
                        None
                    } else {
                        gpu.sync_terminal_font_overlay();
                        Some(overlay::OverlayPopover::TerminalFont)
                    };
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.refresh_cursor_over_ui(event_loop);
            }
            terminal_win::TerminalUiOutcome::ToggleRestyleMode => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.ensure_terminal_renderer().toggle_restyle_theme();
                    gpu.window.request_redraw();
                }
            }
            terminal_win::TerminalUiOutcome::ZoomDelta(delta) => {
                if let Some(gpu) = &mut self.gpu {
                    if gpu.ensure_terminal_renderer().adjust_font_size(delta) {
                        gpu.sync_terminal_font_overlay();
                        gpu.window.request_redraw();
                    }
                }
            }
        }
    }

    fn refresh_cursor_over_ui(&mut self, event_loop: &ActiveEventLoop) {
        if self.fab_drag.as_ref().is_some_and(|d| d.moved) {
            self.cursor_over_ui = true;
            self.apply_native_cursor_icon(CursorIcon::Move);
            return;
        }
        let term_active = self
            .gpu
            .as_ref()
            .is_some_and(|g| g.active_terminal_id.is_some());
        let over_ui = match (&self.gpu, self.last_cursor_pos) {
            (Some(gpu), Some(pos)) if !self.relative_mouse => {
                gpu.overlay_state.point_over_ui(pos.x, pos.y)
            }
            _ => false,
        };
        if term_active {
            self.cursor_over_ui = over_ui;
            if over_ui && self.last_applied_native_icon != Some(CursorIcon::Default) {
                self.show_local_default_cursor();
            }
            return;
        }
        if over_ui != self.cursor_over_ui {
            self.cursor_over_ui = over_ui;
            if over_ui || !self.cursor_in_video {
                self.show_local_default_cursor();
            } else {
                self.apply_scaled_cursor(event_loop);
            }
        } else if over_ui && self.last_applied_native_icon != Some(CursorIcon::Default) {
            self.show_local_default_cursor();
        }
    }

    fn apply_scaled_cursor(&mut self, event_loop: &ActiveEventLoop) {
        // Over the bars or Viewer foreground UI (toolbar/menus/file drawer), show the crisp local
        // default arrow so it never disappears behind the opaque overlay on software-cursor screens.
        if !self.cursor_in_video || self.relative_mouse {
            return;
        }
        if self.cursor_over_ui {
            self.show_local_default_cursor();
            return;
        }
        let Some(gpu) = &self.gpu else {
            return;
        };
        if !self.remote_cursor_visible {
            gpu.window.set_cursor_visible(false);
            #[cfg(target_os = "windows")]
            win32_viewport::set_client_cursor_hidden(&gpu.window);
            #[cfg(target_os = "windows")]
            {
                self.active_win32_cursor = None;
            }
            self.local_cursor_hidden = true;
            self.last_applied_cursor_key = None;
            self.last_applied_native_icon = None;
            return;
        }
        let Some(shape_hash) = self.cached_cursor.as_ref().map(|(h, _)| *h) else {
            self.show_local_default_cursor();
            return;
        };
        // Standard Windows system cursor roles (`IDC_ARROW`, `IDC_IBEAM`, `IDC_HAND`, `IDC_WAIT`,
        // `IDC_SIZE*`, etc.) always use native OS `CursorIcon` handles so Windows renders the
        // Viewer's custom cursor theme / Accessibility pointer / `.ani` animation at 0 ms latency
        // and never turns invisible on custom-cursor Viewers (matches RDP/Citrix/Parsec/v0.2.90).
        if let Some(sys_kind) = aether_proto::decode_system_cursor_kind(&shape_hash) {
            self.apply_native_cursor_icon(system_cursor_kind_to_winit(sys_kind));
            return;
        }
        // When the Viewer PC uses a custom mouse pointer style, never call `CreateIconIndirect`
        // even for non-standard remote cursors or pre-v0.2.103 Hosts.
        if self.prefer_native_system_cursor {
            self.apply_native_cursor_icon(CursorIcon::Default);
            return;
        }
        let Some(gpu) = &self.gpu else {
            return;
        };
        if self.local_cursor_hidden {
            gpu.window.set_cursor_visible(true);
            self.local_cursor_hidden = false;
        }
        let Some((shape_hash, cur)) = &self.cached_cursor else {
            return;
        };
        let host_h = if self.initial_h >= 2 {
            self.initial_h
        } else {
            gpu.video_height.max(1)
        };
        let rendered_h = gpu.present_rect().h as f32;
        let (dw, dh) = scaled_cursor_dims(cur, rendered_h, host_h);
        let key = (*shape_hash, dw, dh);
        if self.last_applied_cursor_key == Some(key) {
            return;
        }
        self.last_applied_native_icon = None;
        #[cfg(target_os = "windows")]
        {
            let _ = event_loop;
            if let Some(win_cur) = self.win32_cursor_cache.get(&key).cloned() {
                win32_viewport::set_client_cursor_custom(&gpu.window, &win_cur);
                self.active_win32_cursor = Some(win_cur);
                self.last_applied_cursor_key = Some(key);
                return;
            }
            let (rgba, w, h, hx, hy) = scale_cursor_proportional(cur, rendered_h, host_h);
            if let Some(win_cur) = win32_viewport::create_argb_cursor(&rgba, w, h, hx, hy) {
                if self.hw_cursor_order.len() >= aether_proto::CURSOR_SHAPE_CACHE_CAPACITY * 2 {
                    if let Some(old_key) = self.hw_cursor_order.pop_front() {
                        self.win32_cursor_cache.remove(&old_key);
                    }
                }
                self.hw_cursor_order.push_back(key);
                self.win32_cursor_cache.insert(key, win_cur.clone());
                win32_viewport::set_client_cursor_custom(&gpu.window, &win_cur);
                self.active_win32_cursor = Some(win_cur);
                self.last_applied_cursor_key = Some(key);
            } else {
                self.show_local_default_cursor();
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            if let Some(hw) = self.hw_cursor_cache.get(&key) {
                gpu.window.set_cursor(hw.clone());
                self.last_applied_cursor_key = Some(key);
                return;
            }
            let (rgba, w, h, hx, hy) = scale_cursor_proportional(cur, rendered_h, host_h);
            if let Ok(src) = CustomCursor::from_rgba(rgba, w, h, hx, hy) {
                let hw_cursor = event_loop.create_custom_cursor(src);
                if self.hw_cursor_order.len() >= aether_proto::CURSOR_SHAPE_CACHE_CAPACITY * 2 {
                    if let Some(old_key) = self.hw_cursor_order.pop_front() {
                        self.hw_cursor_cache.remove(&old_key);
                    }
                }
                self.hw_cursor_order.push_back(key);
                self.hw_cursor_cache.insert(key, hw_cursor.clone());
                gpu.window.set_cursor(hw_cursor);
                self.last_applied_cursor_key = Some(key);
            } else {
                self.show_local_default_cursor();
            }
        }
    }

    fn present_decoded_frame(&mut self, event_loop: &ActiveEventLoop, planes: DecodedYuvPlanes) {
        let dims_changed = self
            .gpu
            .as_ref()
            .map(|g| g.video_width != planes.width || g.video_height != planes.height)
            .unwrap_or(false);
        let present_start = Instant::now();
        if let Some(gpu) = &mut self.gpu {
            gpu.upload_and_present(&planes);
        }
        if let Some(q) = &self.latest_frame {
            q.record_present(present_start.elapsed());
            q.recycle(planes);
        }
        if dims_changed {
            self.apply_scaled_cursor(event_loop);
        }
    }

    /// Re-verifies whether the pointer lies inside the rendered remote picture (querying the live
    /// Win32 client cursor position on Windows) so clicks and scroll wheels never drop on initial
    /// window open, after `Alt+Tab` refocus, or after spurious `WM_MOUSELEAVE` notifications.
    fn handle_overlay_click(&mut self, event_loop: &ActiveEventLoop, click: overlay::OverlayClick) {
        use overlay::OverlayClick as C;
        self.release_forwarded_input();
        match click {
            C::Swallow | C::FullscreenFab => {}
            C::DragTitleBar => {
                if let Some(gpu) = &mut self.gpu {
                    if gpu.overlay_state.open_popover.is_some() {
                        gpu.overlay_state.open_popover = None;
                        gpu.overlay_state.dirty = true;
                        gpu.render_current();
                    }
                    let now = Instant::now();
                    let cur_pos = self.last_cursor_pos.unwrap_or(PhysicalPosition::new(0.0, 0.0));
                    let cur_win_pos = gpu.window.outer_position().ok();
                    let is_dbl = self.last_titlebar_click.is_some_and(|(t, prev_p, prev_w)| {
                        let win_stationary = match (prev_w, cur_win_pos) {
                            (Some(a), Some(b)) => (a.x - b.x).abs() <= 3 && (a.y - b.y).abs() <= 3,
                            _ => true,
                        };
                        win_stationary
                            && now.saturating_duration_since(t) <= Duration::from_millis(450)
                            && (cur_pos.x - prev_p.x).hypot(cur_pos.y - prev_p.y) <= 8.0
                    });
                    if is_dbl {
                        self.last_titlebar_click = None;
                        if gpu.window.fullscreen().is_some() {
                            self.toggle_fullscreen();
                        } else {
                            let next_max = !gpu.window.is_maximized();
                            gpu.window.set_maximized(next_max);
                        }
                    } else {
                        self.last_titlebar_click = Some((now, cur_pos, cur_win_pos));
                        if gpu.window.fullscreen().is_none() {
                            let _ = gpu.window.drag_window();
                        }
                    }
                }
            }
            C::MinimizeWindow => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.hover_pos = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                    gpu.window.set_minimized(true);
                }
            }
            C::ToggleMaximizeWindow => {
                let is_fs = self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.window.fullscreen().is_some());
                if is_fs {
                    self.toggle_fullscreen();
                } else if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.hover_pos = None;
                    gpu.overlay_state.dirty = true;
                    let next_max = !gpu.window.is_maximized();
                    gpu.window.set_maximized(next_max);
                }
            }
            C::TogglePopover(pop) => {
                let mut should_query_shells = false;
                if let Some(gpu) = &mut self.gpu {
                    let opening = gpu.overlay_state.open_popover != Some(pop);
                    gpu.overlay_state.open_popover = if opening { Some(pop) } else { None };
                    if opening && pop == overlay::OverlayPopover::TerminalSwitcher {
                        let sid = gpu.active_session_id;
                        let need_fetch = match gpu.host_shells_by_session.get(&sid) {
                            None => true,
                            Some(cat) => cat.shells.is_empty() && cat.error.is_none(),
                        };
                        if need_fetch {
                            gpu.overlay_state.terminal_shells_loading = true;
                            should_query_shells = true;
                        }
                    }
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if should_query_shells {
                    if let Some(tx) = &self.action_tx {
                        let _ = tx.send(ViewportAction::ListRemoteTerminalShells);
                    }
                }
                self.refresh_cursor_over_ui(event_loop);
            }
            C::SwitchSession(session_id) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.refresh_cursor_over_ui(event_loop);
                if session_id != 0 {
                    if let Some(tx) = &self.action_tx {
                        let _ = tx.send(ViewportAction::SwitchSession(session_id));
                    }
                }
            }
            C::CloseSessionTab(session_id) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.refresh_cursor_over_ui(event_loop);
                if session_id != 0 {
                    if let Some(tx) = &self.action_tx {
                        let _ = tx.send(ViewportAction::DisconnectSession(session_id));
                    }
                }
            }
            C::SelectMonitor(idx) => {
                let (was_in_term, same_mon) = if let Some(gpu) = &mut self.gpu {
                    let was = gpu.active_terminal_id.is_some();
                    let same = gpu.overlay_state.active_monitor == idx;
                    gpu.overlay_state.open_popover = None;
                    if was {
                        gpu.set_active_terminal(None);
                    }
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                    (was, same)
                } else {
                    (false, false)
                };
                if was_in_term {
                    self.sync_terminal_input_mode(event_loop);
                }
                self.refresh_cursor_over_ui(event_loop);
                if !(was_in_term && same_mon) {
                    if let Some(tx) = &self.action_tx {
                        let _ = tx.send(ViewportAction::SelectMonitor(idx));
                    }
                }
            }
            C::ToggleVdd => {
                let was_in_term = if let Some(gpu) = &mut self.gpu {
                    let was = gpu.active_terminal_id.is_some();
                    gpu.overlay_state.open_popover = None;
                    if was {
                        gpu.set_active_terminal(None);
                    }
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                    was
                } else {
                    false
                };
                if was_in_term {
                    self.sync_terminal_input_mode(event_loop);
                }
                self.refresh_cursor_over_ui(event_loop);
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ToggleVirtualDisplay);
                }
            }
            C::RemoveVdd => {
                let was_in_term = if let Some(gpu) = &mut self.gpu {
                    let was = gpu.active_terminal_id.is_some();
                    gpu.overlay_state.open_popover = None;
                    if was {
                        gpu.set_active_terminal(None);
                    }
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                    was
                } else {
                    false
                };
                if was_in_term {
                    self.sync_terminal_input_mode(event_loop);
                }
                self.refresh_cursor_over_ui(event_loop);
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::RemoveVirtualDisplay);
                }
            }
            C::OpenRemoteTerminal(shell) => {
                let (cols, rows) = if let Some(gpu) = &mut self.gpu {
                    if gpu.overlay_state.open_popover.is_some() {
                        gpu.overlay_state.open_popover = None;
                        gpu.overlay_state.dirty = true;
                        gpu.render_current();
                    }
                    gpu.estimate_terminal_grid()
                } else {
                    (112, 32)
                };
                self.refresh_cursor_over_ui(event_loop);
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::OpenRemoteTerminal { shell, cols, rows });
                }
            }
            C::SwitchTerminal(tid) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.set_active_terminal(Some(tid));
                    gpu.render_current();
                }
                self.sync_terminal_input_mode(event_loop);
                self.refresh_cursor_over_ui(event_loop);
            }
            C::CloseTerminal(tid) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.close_terminal(tid);
                    if gpu.overlay_state.terminals.is_empty()
                        && gpu.overlay_state.open_popover == Some(overlay::OverlayPopover::TerminalFont)
                    {
                        gpu.overlay_state.open_popover = None;
                    }
                    gpu.render_current();
                }
                self.sync_terminal_input_mode(event_loop);
                self.refresh_cursor_over_ui(event_loop);
            }
            C::ReturnToDesktop => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.set_active_terminal(None);
                    gpu.render_current();
                }
                self.sync_terminal_input_mode(event_loop);
                self.refresh_cursor_over_ui(event_loop);
            }
            C::SetTerminalFontFamily(fam) => {
                if let Some(gpu) = &mut self.gpu {
                    let tr = gpu.ensure_terminal_renderer();
                    let mut next = tr.prefs.clone();
                    next.font_family = fam;
                    next.custom_font_path = None;
                    tr.apply_font_prefs(next);
                    gpu.sync_terminal_font_overlay();
                    gpu.render_current();
                }
            }
            C::SetTerminalCjkFont(cjk) => {
                if let Some(gpu) = &mut self.gpu {
                    let tr = gpu.ensure_terminal_renderer();
                    let mut next = tr.prefs.clone();
                    next.cjk_fallback = cjk;
                    tr.apply_font_prefs(next);
                    gpu.sync_terminal_font_overlay();
                    gpu.render_current();
                }
            }
            C::TerminalFontSizeDelta(delta) => {
                if let Some(gpu) = &mut self.gpu {
                    if gpu.ensure_terminal_renderer().adjust_font_size(delta) {
                        gpu.sync_terminal_font_overlay();
                        gpu.render_current();
                    }
                }
            }
            C::SetTerminalLineHeight(pct) => {
                if let Some(gpu) = &mut self.gpu {
                    let tr = gpu.ensure_terminal_renderer();
                    let mut next = tr.prefs.clone();
                    next.line_height_pct = pct;
                    tr.apply_font_prefs(next);
                    gpu.sync_terminal_font_overlay();
                    gpu.render_current();
                }
            }
            C::ImportTerminalFontFile => {
                if let Some(proxy) = self.proxy.clone() {
                    let _ = std::thread::Builder::new()
                        .name("aether-font-picker".into())
                        .spawn(move || {
                            if let Some(path) = terminal_fonts::pick_font_file_blocking() {
                                let _ = proxy
                                    .send_event(ViewportEvent::TerminalCustomFontPicked(path));
                            }
                        });
                }
            }
            C::TerminalFontScrollPage(dir) => {
                if let Some(gpu) = &mut self.gpu {
                    let total = 1usize + gpu.overlay_state.terminal_mono_fonts.len();
                    let vis = gpu.overlay_state.terminal_font_visible_rows.max(1);
                    let max_off = total.saturating_sub(vis);
                    let step = vis.saturating_sub(1).max(1);
                    let cur = gpu.overlay_state.terminal_font_scroll;
                    let next = if dir > 0 {
                        cur.saturating_add(step).min(max_off)
                    } else {
                        cur.saturating_sub(step)
                    };
                    if next != cur {
                        gpu.overlay_state.terminal_font_scroll = next;
                        gpu.overlay_state.dirty = true;
                        gpu.render_current();
                    }
                }
            }
            C::ResetTerminalFont => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.ensure_terminal_renderer()
                        .apply_font_prefs(terminal_fonts::TerminalFontPrefs::default());
                    gpu.overlay_state.terminal_font_scroll = 0;
                    gpu.sync_terminal_font_overlay();
                    gpu.render_current();
                }
            }
            C::SetVddRes(width, height) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.refresh_cursor_over_ui(event_loop);
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::SetVddResolution { width, height });
                }
            }
            C::MatchViewerScreen => {
                let (width, height, dpi_percent) = if let Some(gpu) = &mut self.gpu {
                    let scale = gpu.window.scale_factor().clamp(1.0, 4.0);
                    let raw_dpi = (scale * 100.0).round() as u16;
                    const STEPS: &[u16] = &[100, 125, 150, 175, 200, 225, 250, 300, 350, 400];
                    let dpi = *STEPS
                        .iter()
                        .min_by_key(|&&s| s.abs_diff(raw_dpi))
                        .unwrap_or(&100);
                    let (raw_w, raw_h) = if gpu.is_fullscreen_now() {
                        gpu.window
                            .current_monitor()
                            .map(|m| {
                                let sz = m.size();
                                (sz.width, sz.height)
                            })
                            .unwrap_or((gpu.surface_width(), gpu.surface_height()))
                    } else {
                        let top_bar = overlay::effective_top_bar_height_px(scale as f32, false);
                        (
                            gpu.surface_width(),
                            gpu.surface_height().saturating_sub(top_bar),
                        )
                    };
                    let w = (raw_w.clamp(640, 7680) & !1).max(640);
                    let h = (raw_h.clamp(480, 4320) & !1).max(480);
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                    (w, h, dpi)
                } else {
                    (1920, 1080, 100)
                };
                self.refresh_cursor_over_ui(event_loop);
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::MatchViewerVirtualDisplay {
                        width,
                        height,
                        dpi_percent,
                    });
                }
            }
            C::SetVddDpi(dpi) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.refresh_cursor_over_ui(event_loop);
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::SetVddDpi(dpi));
                }
            }
            C::SetDegradeMode(mode) => {
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::SetDegradeMode(mode));
                }
            }
            C::SetResolution(res) => {
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::SetResolution(res));
                }
            }
            C::SetScale(mode) => {
                self.scale_mode = mode;
                if let Some(gpu) = &mut self.gpu {
                    if gpu.is_fullscreen_now() {
                        gpu.fullscreen_scale_override = if mode == DisplayScaleMode::Fit {
                            None
                        } else {
                            Some(mode)
                        };
                    }
                    gpu.set_scale_mode(self.scale_mode);
                    gpu.overlay_state.scale_mode = self.scale_mode;
                    gpu.overlay_state.scale_label = self.scale_mode.zh_label().to_string();
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.apply_scaled_cursor(event_loop);
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ScaleChanged(self.scale_mode));
                }
            }
            C::ToggleFullscreen => {
                self.toggle_fullscreen();
                self.refresh_cursor_over_ui(event_loop);
            }
            C::SetFpsCap(fps) => {
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::SetFpsCap(fps));
                }
            }
            C::ToggleAudio => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.audio_muted = !gpu.overlay_state.audio_muted;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ToggleAudioMute);
                }
            }
            C::SendCtrlAltDel => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::SendCtrlAltDel);
                }
            }
            C::SendCombo(combo) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::SendCombo(combo));
                }
            }
            C::ToggleRelativeMouse => {
                let enable = !self.relative_mouse;
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.relative_mouse = enable;
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.set_relative_mouse(event_loop, enable);
            }
            C::ToggleSysKeyGrab => {
                #[cfg(target_os = "windows")]
                let enabled = {
                    let next = win_ll_hook::toggle_capture();
                    if next {
                        if let Some(gpu) = &self.gpu {
                            win_ll_hook::start_for_window(
                                &gpu.window,
                                &self.input_tx,
                                self.proxy.as_ref(),
                            );
                        }
                    }
                    next
                };
                #[cfg(not(target_os = "windows"))]
                let enabled = self
                    .gpu
                    .as_ref()
                    .map(|g| !g.overlay_state.sys_key_grab)
                    .unwrap_or(true);
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.sys_key_grab = enabled;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
            }
            C::ToggleSwapCtrlCmd => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.swap_ctrl_cmd = !gpu.overlay_state.swap_ctrl_cmd;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ToggleSwapCtrlCmd);
                }
            }
            C::ToggleClipboardSync => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.clipboard_sync_enabled =
                        !gpu.overlay_state.clipboard_sync_enabled;
                    if !gpu.overlay_state.clipboard_sync_enabled {
                        gpu.overlay_state.remote_clipboard_hint = None;
                    }
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ToggleClipboardSync);
                }
            }
            C::PullRemoteClipboardFiles => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::PullRemoteClipboardFiles);
                }
            }
            C::ToggleViewOnly => {
                let next_vo = if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.view_only = !gpu.overlay_state.view_only;
                    if gpu.overlay_state.view_only {
                        gpu.overlay_state.relative_mouse = false;
                    }
                    gpu.overlay_state.dirty = true;
                    let vo = gpu.overlay_state.view_only;
                    gpu.render_current();
                    vo
                } else {
                    false
                };
                if next_vo {
                    if self.relative_mouse {
                        self.set_relative_mouse(event_loop, false);
                    }
                    self.release_forwarded_input();
                    self.show_local_default_cursor();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ToggleViewOnly);
                }
            }
            C::TogglePrivacyScreen => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.privacy_screen = !gpu.overlay_state.privacy_screen;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::TogglePrivacyScreen);
                }
            }
            C::ToggleBlockLocalInput => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.block_local_input = !gpu.overlay_state.block_local_input;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ToggleBlockLocalInput);
                }
            }
            C::ExportDiagnostics => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ExportDiagnostics);
                }
            }
            C::ToggleFiles => {
                let fetch_initial = if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.show_files = !gpu.overlay_state.show_files;
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.dirty = true;
                    let is_open = gpu.overlay_state.show_files;
                    let empty = gpu.overlay_state.file_cwd.is_empty();
                    gpu.render_current();
                    is_open && empty
                } else {
                    false
                };
                self.refresh_cursor_over_ui(event_loop);
                if fetch_initial {
                    if let Some(tx) = &self.action_tx {
                        // Explicitly request `Some("")` (drives / roots view) so even older Hosts
                        // open on the "This PC" drive list rather than a single user folder.
                        let _ = tx.send(ViewportAction::ListRemoteDir(Some(String::new())));
                    }
                }
            }
            C::RequestDisconnect => {
                self.open_disconnect_confirm(event_loop, true);
            }
            C::RequestDisconnectCurrent => {
                self.open_disconnect_confirm(event_loop, false);
            }
            C::CancelDisconnect => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.confirm_disconnect_open = false;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.sync_terminal_input_mode(event_loop);
            }
            C::ConfirmDisconnect => {
                self.confirm_disconnect_now(event_loop);
            }
            C::FileUp => {
                let parent = self
                    .gpu
                    .as_ref()
                    .and_then(|g| g.overlay_state.file_parent.clone());
                if let (Some(tx), Some(p)) = (&self.action_tx, parent) {
                    let _ = tx.send(ViewportAction::ListRemoteDir(Some(p)));
                }
            }
            C::FileRoots => {
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ListRemoteDir(Some(String::new())));
                }
            }
            C::FileRefresh => {
                let cwd = self
                    .gpu
                    .as_ref()
                    .map(|g| g.overlay_state.file_cwd.clone())
                    .filter(|s| !s.is_empty() && s != "This PC")
                    .unwrap_or_default();
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ListRemoteDir(Some(cwd)));
                }
            }
            C::FileClose => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.show_files = false;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.refresh_cursor_over_ui(event_loop);
            }
            C::FileOpenDir(path) => {
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ListRemoteDir(Some(path)));
                }
            }
            C::FilePull(path) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.file_status = Some("正在拉取文件...".into());
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::PullRemoteFile(path));
                }
            }
            C::FilePullDir(path) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.file_status = Some("正在打包并下载远端目录...".into());
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::PullRemoteDir(path));
                }
            }
            C::FileScrollPage(delta) => {
                if let Some(gpu) = &mut self.gpu {
                    let total = gpu.overlay_state.file_entries.len();
                    let vis = gpu.overlay_state.file_visible_rows.max(1);
                    let max_off = total.saturating_sub(vis);
                    let cur = gpu.overlay_state.file_scroll_offset;
                    let next = if delta < 0 {
                        cur.saturating_sub(delta.unsigned_abs() as usize)
                    } else {
                        cur.saturating_add(delta as usize).min(max_off)
                    };
                    if next != cur {
                        gpu.overlay_state.file_scroll_offset = next;
                        gpu.overlay_state.dirty = true;
                        gpu.render_current();
                    }
                }
            }
        }
    }

    fn forward_dropped_files(
        &self,
        paths: Vec<PathBuf>,
        pos_opt: Option<PhysicalPosition<f64>>,
    ) {
        if paths.is_empty() {
            return;
        }
        let Some(tx) = &self.file_drop_tx else {
            return;
        };
        let mut remote_norm_pos: Option<(u16, u16)> = None;
        let mut target_drawer_dir: Option<String> = None;

        if let Some(gpu) = &self.gpu {
            let pos = pos_opt.or(self.last_cursor_pos);
            let mut dropped_on_drawer = false;
            if gpu.overlay_state.show_files {
                if let Some(p) = pos {
                    let (dx, dy, dw, dh) = gpu.overlay_state.file_drawer_rect;
                    let in_drawer = if dw > 0 && dh > 0 {
                        p.x >= f64::from(dx)
                            && p.x < f64::from(dx + dw)
                            && p.y >= f64::from(dy)
                            && p.y < f64::from(dy + dh)
                    } else {
                        let s = gpu.ui_scale();
                        let w = gpu.surface_width();
                        let top_y = if gpu.is_fullscreen_now() {
                            (10.0 * s).round() as u32
                                + (32.0 * s).round() as u32
                                + (4.0 * s).round() as u32
                        } else {
                            gpu.top_bar_px()
                        };
                        let pw = ((460.0 * s).round() as u32)
                            .min(w.saturating_sub((20.0 * s).round() as u32));
                        let py = top_y + (6.0 * s).round() as u32;
                        let px = w.saturating_sub(pw + (8.0 * s).round() as u32);
                        p.x >= f64::from(px) && p.y >= f64::from(py)
                    };
                    if in_drawer {
                        dropped_on_drawer = true;
                        let cwd = gpu.overlay_state.file_cwd.trim();
                        if !cwd.is_empty() && cwd != "This PC" {
                            target_drawer_dir = Some(cwd.to_string());
                        }
                    }
                }
            }
            if !dropped_on_drawer {
                if let Some(p) = pos {
                    let ((nx, ny), inside) = gpu.map_window_pos_to_norm(p);
                    if inside {
                        remote_norm_pos = Some((nx, ny));
                    } else {
                        remote_norm_pos = Some(self.last_norm_pos);
                    }
                } else {
                    remote_norm_pos = Some(self.last_norm_pos);
                }
            }
        } else {
            remote_norm_pos = Some(self.last_norm_pos);
        }

        let _ = tx.send(DroppedFileBatch {
            paths,
            remote_norm_pos,
            target_drawer_dir,
        });
    }

    fn sync_cursor_inside_video(&mut self, event_loop: &ActiveEventLoop) {
        let live_pos = self.gpu.as_ref().and_then(|gpu| {
            #[cfg(target_os = "windows")]
            {
                win32_viewport::query_client_cursor_pos(&gpu.window)
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = gpu;
                self.last_cursor_pos
            }
        });
        let Some(pos) = live_pos else {
            return;
        };
        self.last_cursor_pos = Some(pos);
        let Some(((nx, ny), inside)) =
            self.gpu.as_ref().map(|g| g.map_window_pos_to_norm(pos))
        else {
            return;
        };
        self.cursor_in_video = inside;
        if inside {
            self.refresh_cursor_over_ui(event_loop);
            if !self.cursor_over_ui {
                self.apply_scaled_cursor(event_loop);
            }
        } else {
            self.show_local_default_cursor();
        }
        let is_view_only = self.gpu.as_ref().is_some_and(|g| g.overlay_state.view_only);
        if inside && !is_view_only && (nx, ny) != self.last_norm_pos {
            self.last_norm_pos = (nx, ny);
            if let Some(fast) = self
                .fast_move
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
            {
                fast(nx, ny);
            } else {
                let _ = self
                    .input_tx
                    .send(InputEvent::MouseMove { norm_x: nx, norm_y: ny });
            }
        }
    }

    fn sync_minimized_state(
        &mut self,
        event_loop: &ActiveEventLoop,
        force_min: Option<bool>,
    ) -> bool {
        let is_min = force_min.unwrap_or_else(|| {
            self.gpu.as_ref().is_some_and(|g| {
                g.window.is_minimized().unwrap_or(false) || {
                    let sz = g.live_client_size();
                    sz.width == 0 || sz.height == 0
                }
            })
        });
        if is_min != self.window_minimized {
            self.window_minimized = is_min;
            if let Some(q) = &self.latest_frame {
                q.set_minimized(is_min);
                if is_min {
                    q.clear_cached_buffers();
                }
            }
            if is_min {
                if let Some(gpu) = &mut self.gpu {
                    gpu.shrink_for_minimize();
                }
                trim_process_working_set();
            }
            if let Some(tx) = &self.action_tx {
                let _ = tx.send(ViewportAction::WindowMinimized(is_min));
            }
            if !is_min {
                self.sync_cursor_inside_video(event_loop);
                if let Some(gpu) = &self.gpu {
                    gpu.window.request_redraw();
                }
            }
        }
        is_min
    }
    fn dispatch_local_hotkey(
        &mut self,
        event_loop: &ActiveEventLoop,
        code: KeyCode,
        shift: bool,
    ) -> bool {
        match code {
            KeyCode::KeyS if !shift => {
                self.release_forwarded_input();
                self.scale_mode = self.scale_mode.next();
                if let Some(gpu) = &mut self.gpu {
                    if gpu.is_fullscreen_now() {
                        gpu.fullscreen_scale_override = if self.scale_mode == DisplayScaleMode::Fit {
                            None
                        } else {
                            Some(self.scale_mode)
                        };
                    }
                    gpu.set_scale_mode(self.scale_mode);
                    gpu.overlay_state.scale_mode = self.scale_mode;
                    gpu.overlay_state.scale_label = self.scale_mode.zh_label().to_string();
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.apply_scaled_cursor(event_loop);
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ScaleChanged(self.scale_mode));
                }
                true
            }
            KeyCode::KeyH if !shift => {
                self.release_forwarded_input();
                self.handle_overlay_click(
                    event_loop,
                    overlay::OverlayClick::TogglePopover(overlay::OverlayPopover::StatusDetails),
                );
                true
            }
            KeyCode::KeyR if !shift => {
                self.release_forwarded_input();
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::CycleResolution);
                }
                true
            }
            #[cfg(target_os = "macos")]
            KeyCode::KeyM if shift => {
                self.release_forwarded_input();
                self.mac_swap_cmd_ctrl = !self.mac_swap_cmd_ctrl;
                tracing::info!(
                    "macOS Command <-> Control swap {}",
                    if self.mac_swap_cmd_ctrl { "ENABLED" } else { "DISABLED" }
                );
                true
            }
            KeyCode::KeyM if !shift => {
                self.release_forwarded_input();
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::CycleMonitor);
                }
                true
            }
            KeyCode::KeyV if !shift => {
                self.release_forwarded_input();
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ToggleVirtualDisplay);
                }
                true
            }
            KeyCode::KeyA if !shift => {
                self.release_forwarded_input();
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.audio_muted = !gpu.overlay_state.audio_muted;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::ToggleAudioMute);
                }
                true
            }
            code @ (KeyCode::Digit1
            | KeyCode::Digit2
            | KeyCode::Digit3
            | KeyCode::Digit4
            | KeyCode::Digit5
            | KeyCode::Digit6
            | KeyCode::Digit7
            | KeyCode::Digit8
            | KeyCode::Digit9)
                if !shift =>
            {
                self.release_forwarded_input();
                let idx = match code {
                    KeyCode::Digit1 => 0,
                    KeyCode::Digit2 => 1,
                    KeyCode::Digit3 => 2,
                    KeyCode::Digit4 => 3,
                    KeyCode::Digit5 => 4,
                    KeyCode::Digit6 => 5,
                    KeyCode::Digit7 => 6,
                    KeyCode::Digit8 => 7,
                    _ => 8,
                };
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::SelectMonitor(idx));
                }
                true
            }
            KeyCode::KeyF if !shift => {
                self.release_forwarded_input();
                self.toggle_fullscreen();
                true
            }
            KeyCode::BracketRight if !shift => {
                self.release_forwarded_input();
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::CycleNextSession);
                }
                true
            }
            KeyCode::KeyZ if shift => {
                let enable = !self.relative_mouse;
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.relative_mouse = enable;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
                self.set_relative_mouse(event_loop, enable);
                true
            }
            KeyCode::KeyQ if shift => {
                self.release_forwarded_input();
                #[cfg(target_os = "windows")]
                {
                    let enabled = win_ll_hook::toggle_capture();
                    if let Some(gpu) = &mut self.gpu {
                        gpu.overlay_state.sys_key_grab = enabled;
                        gpu.overlay_state.dirty = true;
                        gpu.render_current();
                    }
                    tracing::info!(
                        "System key grab (Win / Alt+Tab) {}",
                        if enabled { "ENABLED" } else { "PAUSED (local desktop unlocked)" }
                    );
                }
                true
            }
            _ => false,
        }
    }
}

impl ApplicationHandler<ViewportEvent> for ViewportApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.gpu.is_some() {
            return;
        }
        let (win_size, win_pos) = self.initial_window_layout(event_loop);
        let mut attrs = Window::default_attributes()
            .with_title(&self.window_title_prefix)
            .with_inner_size(win_size);
        #[cfg(not(target_os = "windows"))]
        {
            attrs = attrs.with_decorations(false);
        }
        if let Some(pos) = win_pos {
            attrs = attrs.with_position(winit::dpi::Position::Physical(pos));
        }

        match event_loop.create_window(attrs) {
            Ok(win) => {
                #[cfg(target_os = "windows")]
                event_loop.listen_device_events(winit::event_loop::DeviceEvents::Never);
                win.set_ime_allowed(false);
                #[cfg(target_os = "windows")]
                win32_viewport::harden_window_input(&win, win_size, win_pos, self.proxy.clone());
                let win_arc = Arc::new(win);
                let peer_label = derive_peer_label(&self.window_title_prefix);
                match GpuVideoState::new(
                    win_arc,
                    self.initial_w,
                    self.initial_h,
                    self.scale_mode,
                    peer_label,
                ) {
                    Ok(mut state) => {
                        let size = state.live_client_size();
                        // Install `WH_KEYBOARD_LL` on the `winit` UI thread AFTER `GpuVideoState::new`
                        // (DX12 adapter + shader compile takes ~500 ms) so Windows never sees a stalled
                        // message loop during startup.
                        #[cfg(target_os = "windows")]
                        {
                            win_ll_hook::start_for_window(
                                &state.window,
                                &self.input_tx,
                                self.proxy.as_ref(),
                            );
                            state.overlay_state.sys_key_grab = win_ll_hook::is_capture_enabled();
                        }
                        self.gpu = Some(state);
                        if let Some(pending) = self.pending_toolbar_event.take() {
                            self.user_event(event_loop, pending);
                        }
                        if let Some(pending_tabs) = self.pending_session_tabs_event.take() {
                            self.user_event(event_loop, pending_tabs);
                        }
                        for pending_shells in std::mem::take(&mut self.pending_host_shells_events) {
                            self.user_event(event_loop, pending_shells);
                        }
                        self.report_surface_size(size);
                        self.sync_cursor_inside_video(event_loop);
                    }
                    Err(err) => {
                        tracing::error!("failed to initialize wgpu viewport: {err:#}");
                        event_loop.exit();
                    }
                }
            }
            Err(err) => {
                tracing::error!("failed to create viewport window: {err:#}");
                event_loop.exit();
            }
        }
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: ViewportEvent) {
        match event {
            ViewportEvent::FrameAvailable => {
                // Defer 12.4 MB 4K texture upload + DXGI `Present` to `WindowEvent::RedrawRequested`
                // (`WM_PAINT`), which has strictly lower Win32 message priority than `WM_INPUT`,
                // `WM_KEYDOWN`, `WM_LBUTTONDOWN`, and `WM_MOUSEMOVE` — guaranteeing keyboard & mouse
                // input always preempts 4K frame rendering with 0 ms UI queue lag!
                if self.window_minimized {
                    if let Some(q) = &self.latest_frame {
                        while let Some(planes) = q.take_latest() {
                            q.recycle(planes);
                        }
                    }
                    return;
                }
                if let Some(gpu) = &self.gpu {
                    // While the embedded terminal occupies the canvas, skip waking RedrawRequested
                    // for hidden remote-desktop video frames (latest_frame still keeps the freshest
                    // frame ready for instant zero-flicker return when switching back to desktop).
                    if gpu.active_terminal_id.is_none() {
                        gpu.window.request_redraw();
                    }
                }
            }
            ViewportEvent::PresentFrame(planes) => {
                self.present_decoded_frame(event_loop, planes);
            }
            ViewportEvent::NativeFilesDropped { paths, client_pos } => {
                self.forward_dropped_files(
                    paths,
                    Some(PhysicalPosition::new(client_pos.0, client_pos.1)),
                );
            }
            ViewportEvent::UpdateCursorShape {
                shape_hash,
                rgba,
                width,
                height,
                hotspot_x,
                hotspot_y,
            } => {
                if !has_visible_cursor_pixels(&rgba, width, height) {
                    self.cached_cursor = None;
                    self.last_applied_cursor_key = None;
                    self.apply_scaled_cursor(event_loop);
                    return;
                }
                let entry = CachedRemoteCursor {
                    rgba,
                    width,
                    height,
                    hotspot_x,
                    hotspot_y,
                };
                if let Some(evicted_hash) =
                    self.cursor_shape_cache.insert(shape_hash, entry.clone())
                {
                    #[cfg(not(target_os = "windows"))]
                    self.hw_cursor_cache.retain(|k, _| k.0 != evicted_hash);
                    #[cfg(target_os = "windows")]
                    self.win32_cursor_cache.retain(|k, _| k.0 != evicted_hash);
                    self.hw_cursor_order.retain(|k| k.0 != evicted_hash);
                }
                self.cached_cursor = Some((shape_hash, entry));
                self.apply_scaled_cursor(event_loop);
            }
            ViewportEvent::SelectCursorShape { shape_hash } => {
                if let Some(entry) = self.cursor_shape_cache.select(&shape_hash) {
                    self.cached_cursor = Some((shape_hash, entry));
                    self.apply_scaled_cursor(event_loop);
                } else {
                    let now = Instant::now();
                    let allow_req = self
                        .last_cursor_refresh_req_at
                        .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(150));
                    if allow_req {
                        self.last_cursor_refresh_req_at = Some(now);
                        if let Some(tx) = &self.action_tx {
                            let _ = tx.send(ViewportAction::RequestCursorShapeRefresh);
                        }
                    }
                }
            }
            ViewportEvent::UpdateCursorPos {
                visible,
                ..
            } => {
                // Absolute-mouse mode: the local pointer is driven 100% by the local OS/hardware
                // cursor (0ms, zero drift). The Host's pointer position is deliberately NOT applied
                // back to the local cursor: a stale or hotspot-offset remote coordinate arriving
                // after the user stops moving used to yank the local pointer by several pixels.
                // Only show/hide is synced so a software-baked 4K virtual display hides Cursor #2.
                let effective_visible = visible || self.force_cursor_visible;
                if self.logged_raw_remote_vis != Some(visible) {
                    self.logged_raw_remote_vis = Some(visible);
                    let active_is_vdd = self
                        .gpu
                        .as_ref()
                        .is_some_and(|g| g.overlay_state.active_is_vdd);
                    let active_mon = self
                        .gpu
                        .as_ref()
                        .map_or(0, |g| g.overlay_state.active_monitor);
                    tracing::info!(
                        "Viewer remote cursor visibility update: host_visible={} -> effective_visible={} (force_visible={}, active_monitor={}, active_is_vdd={}, prefer_native={})",
                        visible,
                        effective_visible,
                        self.force_cursor_visible,
                        active_mon,
                        active_is_vdd,
                        self.prefer_native_system_cursor
                    );
                }
                let vis_changed = effective_visible != self.remote_cursor_visible;
                self.remote_cursor_visible = effective_visible;
                if vis_changed || (!effective_visible && !self.local_cursor_hidden) {
                    self.apply_scaled_cursor(event_loop);
                }
            }
            ViewportEvent::UpdateRemoteDesktopSize { width, height } => {
                let w = width.max(2);
                let h = height.max(2);
                let changed = self.initial_w != w || self.initial_h != h;
                if changed {
                    self.initial_w = w;
                    self.initial_h = h;
                    self.last_applied_cursor_key = None;
                    self.apply_scaled_cursor(event_loop);
                }
                // Snap the Host cursor immediately to the live local pointer position after any
                // monitor switch or virtual-display resize instead of leaving it stranded at center.
                self.last_norm_pos = (u16::MAX, u16::MAX);
                self.sync_cursor_inside_video(event_loop);
            }
            ViewportEvent::UpdateTitleStats(stats) => {
                if let Some(gpu) = &mut self.gpu {
                    let full_title = format!("{} | {}", self.window_title_prefix, stats);
                    if gpu.last_window_title != full_title {
                        gpu.window.set_title(&full_title);
                        gpu.last_window_title = full_title;
                    }
                }
            }
            ViewportEvent::UpdateHudTelemetry {
                title_suffix,
                pill_text,
                warn,
                details,
            } => {
                if let Some(gpu) = &mut self.gpu {
                    let full_title = if title_suffix.is_empty() {
                        self.window_title_prefix.clone()
                    } else {
                        format!("{}  ·  {}", self.window_title_prefix, title_suffix)
                    };
                    if gpu.last_window_title != full_title {
                        gpu.window.set_title(&full_title);
                        gpu.last_window_title = full_title;
                    }
                    // Fullscreen mode hides the top bar (including `session_timer_text`,
                    // `hud_pill_text`, and `active_note`) and only renders the small corner FAB
                    // signal indicator. Do not mark the 33 MB fullscreen overlay dirty on hidden
                    // 1 Hz timer ticks when signal/warn state hasn't changed!
                    let bar_changed = if gpu.overlay_state.is_fullscreen {
                        gpu.overlay_state.hud_warn != warn
                            || gpu.overlay_state.status_details.signal_level != details.signal_level
                    } else {
                        gpu.overlay_state.hud_pill_text != pill_text
                            || gpu.overlay_state.hud_warn != warn
                            || gpu.overlay_state.status_details.signal_level != details.signal_level
                            || gpu.overlay_state.status_details.session_timer_text
                                != details.session_timer_text
                            || gpu.overlay_state.status_details.active_note != details.active_note
                    };
                    let details_changed = gpu.overlay_state.status_details != details;
                    gpu.overlay_state.hud_pill_text = pill_text;
                    gpu.overlay_state.hud_warn = warn;
                    gpu.overlay_state.status_details = details;
                    let need_redraw = bar_changed
                        || (details_changed
                            && gpu.overlay_state.open_popover
                                == Some(overlay::OverlayPopover::StatusDetails));
                    if need_redraw {
                        gpu.overlay_state.dirty = true;
                        gpu.window.request_redraw();
                    }
                }
            }
            ViewportEvent::SetOverlayStatus(banner) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.reconnect_banner = banner;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
            }
            ViewportEvent::SetRemoteClipboardHint(hint) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.remote_clipboard_hint = hint;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
            }
            ViewportEvent::UpdateToolbarState {
                resolution,
                resolution_label,
                scale_mode,
                scale_label,
                monitor_count,
                active_monitor,
                monitor_label,
                vdd_enabled,
                active_is_vdd,
                vdd_dims,
                vdd_dpi,
                degrade_mode,
                yuv444_supported,
                fps_cap,
                audio_muted,
                swap_ctrl_cmd,
                clipboard_sync_enabled,
                view_only,
                privacy_screen,
                block_local_input,
            } => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.resolution = resolution;
                    gpu.overlay_state.resolution_label = resolution_label;
                    gpu.overlay_state.scale_mode = scale_mode;
                    gpu.overlay_state.scale_label = scale_label;
                    gpu.overlay_state.monitor_count = monitor_count;
                    gpu.overlay_state.active_monitor = active_monitor;
                    gpu.overlay_state.monitor_label = monitor_label;
                    gpu.overlay_state.vdd_enabled = vdd_enabled;
                    gpu.overlay_state.active_is_vdd = active_is_vdd;
                    if !vdd_enabled {
                        gpu.overlay_state.known_vdd_monitor = None;
                    } else if active_is_vdd {
                        gpu.overlay_state.known_vdd_monitor = Some(active_monitor);
                    } else if gpu.overlay_state.known_vdd_monitor.is_none() && monitor_count >= 2 {
                        gpu.overlay_state.known_vdd_monitor = Some(monitor_count - 1);
                    }
                    gpu.overlay_state.vdd_dims = vdd_dims;
                    gpu.overlay_state.vdd_dpi = vdd_dpi;
                    gpu.overlay_state.degrade_mode = degrade_mode;
                    gpu.overlay_state.yuv444_supported = yuv444_supported;
                    gpu.overlay_state.fps_cap = fps_cap;
                    gpu.overlay_state.audio_muted = audio_muted;
                    gpu.overlay_state.swap_ctrl_cmd = swap_ctrl_cmd;
                    gpu.overlay_state.clipboard_sync_enabled = clipboard_sync_enabled;
                    gpu.overlay_state.view_only = view_only;
                    gpu.overlay_state.privacy_screen = privacy_screen;
                    gpu.overlay_state.block_local_input = block_local_input;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                } else {
                    self.pending_toolbar_event = Some(ViewportEvent::UpdateToolbarState {
                        resolution,
                        resolution_label,
                        scale_mode,
                        scale_label,
                        monitor_count,
                        active_monitor,
                        monitor_label,
                        vdd_enabled,
                        active_is_vdd,
                        vdd_dims,
                        vdd_dpi,
                        degrade_mode,
                        yuv444_supported,
                        fps_cap,
                        audio_muted,
                        swap_ctrl_cmd,
                        clipboard_sync_enabled,
                        view_only,
                        privacy_screen,
                        block_local_input,
                    });
                }
            }
            ViewportEvent::RemoteDirListing {
                ok,
                resolved_path,
                parent_path,
                entries,
                error,
            } => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.file_cwd = resolved_path;
                    gpu.overlay_state.file_parent = parent_path;
                    gpu.overlay_state.file_entries = if ok { entries } else { Vec::new() };
                    gpu.overlay_state.file_scroll_offset = 0;
                    gpu.overlay_state.file_error = error;
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
            }
            ViewportEvent::FileTransferStatus(msg) => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.file_status = Some(msg);
                    gpu.overlay_state.dirty = true;
                    gpu.render_current();
                }
            }
            ViewportEvent::OpenTerminalWindow(spec) => {
                let mut became_active = false;
                if let Some(gpu) = &mut self.gpu {
                    if gpu.active_session_id == 0 && spec.session_id != 0 {
                        gpu.active_session_id = spec.session_id;
                    }
                    let sid = spec.session_id;
                    let tid = spec.terminal_id;
                    if !spec.available_shells.is_empty() {
                        gpu.host_shells_by_session.insert(
                            sid,
                            HostShellCatalog {
                                shells: spec.available_shells.clone(),
                                os_name: spec.os_name.clone(),
                                loaded: true,
                                error: None,
                            },
                        );
                    }
                    // Reuse the lowest freed slot number (`1, 2, 3, ...`) for this Host so
                    // closing `终端 2` and creating a new terminal gives `终端 2` again.
                    let next_num = (1u32..)
                        .find(|&n| {
                            !gpu.terminals
                                .iter()
                                .any(|t| t.session_id == sid && t.label_index == n)
                        })
                        .unwrap_or(1);
                    let term = terminal_win::EmbeddedTerminal::new(spec, next_num);
                    gpu.terminals.push(term);
                    if sid == gpu.active_session_id {
                        gpu.overlay_state.open_popover = None;
                        gpu.set_active_terminal(Some(tid));
                        gpu.render_current();
                        became_active = true;
                    } else {
                        gpu.last_terminal_by_session.insert(sid, Some(tid));
                    }
                }
                if became_active {
                    self.sync_terminal_input_mode(event_loop);
                }
            }
            ViewportEvent::TerminalOutput { terminal_id, bytes } => {
                if let Some(gpu) = &mut self.gpu {
                    let mut title_changed = false;
                    let mut belongs_to_active_host = false;
                    let mut osc52_clip: Option<String> = None;
                    if let Some(term) = gpu
                        .terminals
                        .iter_mut()
                        .find(|t| t.terminal_id == terminal_id)
                    {
                        let (tc, osc) = term.push_output(&bytes);
                        title_changed = tc;
                        osc52_clip = osc;
                        belongs_to_active_host = term.session_id == gpu.active_session_id;
                    }
                    if let Some(clip_text) = osc52_clip {
                        if gpu.overlay_state.clipboard_sync_enabled && belongs_to_active_host {
                            if let Ok(mut cb) = arboard::Clipboard::new() {
                                let _ = cb.set_text(clip_text);
                            }
                        }
                    }
                    if title_changed && belongs_to_active_host {
                        gpu.sync_terminal_overlay();
                    }
                    if gpu.active_terminal_id == Some(terminal_id)
                        || (title_changed
                            && belongs_to_active_host
                            && gpu.overlay_state.open_popover
                                == Some(overlay::OverlayPopover::TerminalSwitcher))
                    {
                        // Coalesce rapid PTY bursts (oh-my-posh / PSReadLine / logs) into one
                        // smooth VSync-paced RedrawRequested frame instead of blocking per chunk.
                        gpu.window.request_redraw();
                    }
                }
            }
            ViewportEvent::UpdateHostTerminalShells {
                session_id,
                available_shells,
                os_name,
                error,
            } => {
                if let Some(gpu) = &mut self.gpu {
                    if gpu.active_session_id == 0 && session_id != 0 {
                        gpu.active_session_id = session_id;
                    }
                    let should_preserve_existing = available_shells.is_empty()
                        && error.is_none()
                        && gpu
                            .host_shells_by_session
                            .get(&session_id)
                            .is_some_and(|c| !c.shells.is_empty());
                    if !should_preserve_existing {
                        gpu.host_shells_by_session.insert(
                            session_id,
                            HostShellCatalog {
                                shells: available_shells,
                                os_name,
                                loaded: true,
                                error,
                            },
                        );
                    }
                    if gpu.active_session_id == session_id {
                        gpu.sync_terminal_overlay();
                        if gpu.overlay_state.open_popover
                            == Some(overlay::OverlayPopover::TerminalSwitcher)
                        {
                            gpu.render_current();
                        }
                    }
                } else {
                    self.pending_host_shells_events.push(
                        ViewportEvent::UpdateHostTerminalShells {
                            session_id,
                            available_shells,
                            os_name,
                            error,
                        },
                    );
                }
            }
            ViewportEvent::TerminalExited { terminal_id, code } => {
                if let Some(gpu) = &mut self.gpu {
                    let mut belongs_to_active_host = false;
                    if let Some(term) = gpu
                        .terminals
                        .iter_mut()
                        .find(|t| t.terminal_id == terminal_id)
                    {
                        term.on_exited(code);
                        belongs_to_active_host = term.session_id == gpu.active_session_id;
                    }
                    if belongs_to_active_host {
                        gpu.sync_terminal_overlay();
                    }
                    if gpu.active_terminal_id == Some(terminal_id)
                        || (belongs_to_active_host
                            && gpu.overlay_state.open_popover
                                == Some(overlay::OverlayPopover::TerminalSwitcher))
                    {
                        gpu.render_current();
                    }
                }
            }
            ViewportEvent::TerminalError { terminal_id, error } => {
                if let Some(gpu) = &mut self.gpu {
                    let mut belongs_to_active_host = false;
                    if let Some(term) = gpu
                        .terminals
                        .iter_mut()
                        .find(|t| t.terminal_id == terminal_id)
                    {
                        term.on_error(&error);
                        belongs_to_active_host = term.session_id == gpu.active_session_id;
                    }
                    if belongs_to_active_host {
                        gpu.sync_terminal_overlay();
                    }
                    if gpu.active_terminal_id == Some(terminal_id)
                        || (belongs_to_active_host
                            && gpu.overlay_state.open_popover
                                == Some(overlay::OverlayPopover::TerminalSwitcher))
                    {
                        gpu.render_current();
                    }
                }
            }
            ViewportEvent::CloseSessionTerminals { session_id } => {
                if let Some(gpu) = &mut self.gpu {
                    let was_active_host = gpu.active_session_id == session_id;
                    gpu.close_session_terminals(session_id);
                    if was_active_host {
                        gpu.render_current();
                    }
                }
                self.sync_terminal_input_mode(event_loop);
            }
            ViewportEvent::TerminalCustomFontPicked(path) => {
                if let Some(gpu) = &mut self.gpu {
                    let tr = gpu.ensure_terminal_renderer();
                    let mut next = tr.prefs.clone();
                    next.custom_font_path = Some(path.to_string_lossy().into_owned());
                    tr.apply_font_prefs(next);
                    gpu.sync_terminal_font_overlay();
                    gpu.render_current();
                }
            }
            #[cfg(target_os = "windows")]
            ViewportEvent::LocalHotkey { vk, shift } => {
                if let Some(code) = vk_to_local_hotkey_keycode(vk) {
                    let _ = self.dispatch_local_hotkey(event_loop, code, shift);
                }
            }
            #[cfg(target_os = "windows")]
            ViewportEvent::FallbackToDedicatedHookThread => {
                win_ll_hook::fallback_to_dedicated_thread();
            }
            #[cfg(target_os = "windows")]
            ViewportEvent::SendLocalWinMask => {
                win_ll_hook::mask_local_win_without_rehook();
            }
            ViewportEvent::UpdateSessionTabs {
                sessions,
                active_peer_label,
                active_title_prefix,
            } => {
                if let Some(gpu) = &mut self.gpu {
                    let bar_changed = gpu.overlay_state.sessions.len() != sessions.len()
                        || (!active_peer_label.is_empty()
                            && gpu.overlay_state.peer_label != active_peer_label);
                    let list_changed = gpu.overlay_state.sessions != sessions;
                    if gpu.active_session_id == 0 {
                        if let Some(act) = sessions.iter().find(|s| s.is_active) {
                            gpu.active_session_id = act.session_id;
                            gpu.sync_terminal_overlay();
                        }
                    }
                    gpu.overlay_state.sessions = sessions;
                    if !active_peer_label.is_empty() {
                        gpu.overlay_state.peer_label = active_peer_label;
                    }
                    if !active_title_prefix.is_empty()
                        && self.window_title_prefix != active_title_prefix
                    {
                        self.window_title_prefix = active_title_prefix.clone();
                        let full_title = if gpu.overlay_state.hud_pill_text.is_empty() {
                            active_title_prefix
                        } else {
                            format!(
                                "{}  ·  {}",
                                active_title_prefix, gpu.overlay_state.hud_pill_text
                            )
                        };
                        if gpu.last_window_title != full_title {
                            gpu.window.set_title(&full_title);
                            gpu.last_window_title = full_title;
                        }
                    }
                    let switcher_open = gpu.overlay_state.open_popover
                        == Some(overlay::OverlayPopover::SessionSwitcher);
                    if bar_changed || (list_changed && switcher_open) {
                        gpu.overlay_state.dirty = true;
                        gpu.window.request_redraw();
                    }
                } else {
                    if !active_title_prefix.is_empty() {
                        self.window_title_prefix = active_title_prefix.clone();
                    }
                    self.pending_session_tabs_event = Some(ViewportEvent::UpdateSessionTabs {
                        sessions,
                        active_peer_label,
                        active_title_prefix,
                    });
                }
            }
            ViewportEvent::ActivateSession {
                session_id,
                peer_label,
                title_prefix,
                desktop_size,
                latest_frame,
                toolbar,
                hud,
                overlay_status,
                dir_listing,
                file_status,
                cursor_visible,
            } => {
                self.release_forwarded_input();
                if self.relative_mouse {
                    self.set_relative_mouse(event_loop, false);
                }
                self.window_title_prefix = title_prefix.clone();
                self.initial_w = desktop_size.0.max(2);
                self.initial_h = desktop_size.1.max(2);
                self.latest_frame = Some(latest_frame);
                self.cached_cursor = None;
                self.last_applied_cursor_key = None;
                self.logged_raw_remote_vis = None;
                self.remote_cursor_visible = cursor_visible;
                self.last_norm_pos = (u16::MAX, u16::MAX);

                if let Some(gpu) = &mut self.gpu {
                    let prev_sid = gpu.active_session_id;
                    let prev_tid = gpu.active_terminal_id;
                    gpu.last_terminal_by_session.insert(prev_sid, prev_tid);
                    gpu.active_session_id = session_id;
                    let restored_tid = gpu
                        .last_terminal_by_session
                        .get(&session_id)
                        .copied()
                        .flatten()
                        .filter(|tid| {
                            gpu.terminals
                                .iter()
                                .any(|t| t.terminal_id == *tid && t.session_id == session_id)
                        });
                    gpu.active_terminal_id = restored_tid;
                    gpu.maybe_release_terminal_buffers();
                    gpu.sync_terminal_overlay();
                    gpu.overlay_state.peer_label = peer_label;
                    gpu.overlay_state.open_popover = None;
                    gpu.overlay_state.confirm_disconnect_open = false;
                    gpu.overlay_state.reconnect_banner = overlay_status;
                    gpu.overlay_state.file_status = file_status;
                    gpu.overlay_state.file_cwd.clear();
                    gpu.overlay_state.file_parent = None;
                    gpu.overlay_state.file_entries.clear();
                    gpu.overlay_state.file_scroll_offset = 0;
                    gpu.overlay_state.file_error = None;
                    gpu.overlay_state.known_vdd_monitor = None;
                    gpu.overlay_state.hud_pill_text = "连接中".into();
                    gpu.overlay_state.hud_warn = false;
                    gpu.overlay_state.status_details = overlay::StatusDetailsSnapshot::default();
                    gpu.pan_x = 0.0;
                    gpu.pan_y = 0.0;

                    if let Some(tb) = toolbar {
                        if let ViewportEvent::UpdateToolbarState {
                            resolution,
                            resolution_label,
                            scale_mode,
                            scale_label,
                            monitor_count,
                            active_monitor,
                            monitor_label,
                            vdd_enabled,
                            active_is_vdd,
                            vdd_dims,
                            vdd_dpi,
                            degrade_mode,
                            yuv444_supported,
                            fps_cap,
                            audio_muted,
                            swap_ctrl_cmd,
                            clipboard_sync_enabled,
                            view_only,
                            privacy_screen,
                            block_local_input,
                        } = *tb
                        {
                            self.scale_mode = scale_mode;
                            gpu.set_scale_mode(scale_mode);
                            gpu.overlay_state.resolution = resolution;
                            gpu.overlay_state.resolution_label = resolution_label;
                            gpu.overlay_state.scale_mode = scale_mode;
                            gpu.overlay_state.scale_label = scale_label;
                            gpu.overlay_state.monitor_count = monitor_count;
                            gpu.overlay_state.active_monitor = active_monitor;
                            gpu.overlay_state.monitor_label = monitor_label;
                            gpu.overlay_state.vdd_enabled = vdd_enabled;
                            gpu.overlay_state.active_is_vdd = active_is_vdd;
                            if vdd_enabled && active_is_vdd {
                                gpu.overlay_state.known_vdd_monitor = Some(active_monitor);
                            } else if vdd_enabled && monitor_count >= 2 {
                                gpu.overlay_state.known_vdd_monitor = Some(monitor_count - 1);
                            }
                            gpu.overlay_state.vdd_dims = vdd_dims;
                            gpu.overlay_state.vdd_dpi = vdd_dpi;
                            gpu.overlay_state.degrade_mode = degrade_mode;
                            gpu.overlay_state.yuv444_supported = yuv444_supported;
                            gpu.overlay_state.fps_cap = fps_cap;
                            gpu.overlay_state.audio_muted = audio_muted;
                            gpu.overlay_state.swap_ctrl_cmd = swap_ctrl_cmd;
                            gpu.overlay_state.clipboard_sync_enabled = clipboard_sync_enabled;
                            gpu.overlay_state.view_only = view_only;
                            gpu.overlay_state.privacy_screen = privacy_screen;
                            gpu.overlay_state.block_local_input = block_local_input;
                        }
                    }

                    let mut next_title = title_prefix;
                    if let Some(h) = hud {
                        if let ViewportEvent::UpdateHudTelemetry {
                            title_suffix,
                            pill_text,
                            warn,
                            details,
                        } = *h
                        {
                            if !title_suffix.is_empty() {
                                next_title = format!("{}  ·  {}", next_title, title_suffix);
                            }
                            gpu.overlay_state.hud_pill_text = pill_text;
                            gpu.overlay_state.hud_warn = warn;
                            gpu.overlay_state.status_details = details;
                        }
                    }
                    let mut refetch_files_on_switch = false;
                    if let Some(dl) = dir_listing {
                        if let ViewportEvent::RemoteDirListing {
                            ok,
                            resolved_path,
                            parent_path,
                            entries,
                            error,
                        } = *dl
                        {
                            gpu.overlay_state.file_cwd = resolved_path;
                            gpu.overlay_state.file_parent = parent_path;
                            gpu.overlay_state.file_entries = if ok { entries } else { Vec::new() };
                            gpu.overlay_state.file_error = error;
                        }
                    } else if gpu.overlay_state.show_files {
                        refetch_files_on_switch = true;
                    }
                    if gpu.last_window_title != next_title {
                        gpu.window.set_title(&next_title);
                        gpu.last_window_title = next_title;
                    }
                    gpu.overlay_state.dirty = true;
                    if refetch_files_on_switch {
                        if let Some(tx) = &self.action_tx {
                            let _ = tx.send(ViewportAction::ListRemoteDir(Some(String::new())));
                        }
                    }
                } else if let Some(tb) = toolbar {
                    self.pending_toolbar_event = Some(*tb);
                }

                let cached_frame = self
                    .latest_frame
                    .as_ref()
                    .and_then(LatestFrameQueue::take_latest_or_snapshot);
                if let Some(planes) = cached_frame {
                    self.present_decoded_frame(event_loop, planes);
                    if let Some(gpu) = &mut self.gpu {
                        if gpu.active_terminal_id.is_some() {
                            gpu.render_current();
                        }
                    }
                } else if let Some(gpu) = &mut self.gpu {
                    gpu.has_first_frame = false;
                    gpu.render_current();
                }

                let live_size = self.gpu.as_ref().map(|g| g.live_client_size());
                if let Some(sz) = live_size {
                    self.report_surface_size(sz);
                }
                self.sync_terminal_input_mode(event_loop);
            }
            ViewportEvent::BringToFront => {
                if let Some(gpu) = &self.gpu {
                    if gpu.window.is_minimized().unwrap_or(false) {
                        gpu.window.set_minimized(false);
                    }
                    gpu.window.focus_window();
                    #[cfg(target_os = "windows")]
                    win32_viewport::bring_window_to_front(&gpu.window);
                }
            }
            ViewportEvent::ForceDisconnectAndExit => {
                if let Some(gpu) = &mut self.gpu {
                    gpu.overlay_state.confirm_disconnect_all = true;
                }
                self.confirm_disconnect_now(event_loop);
            }
            ViewportEvent::CloseSession => {
                #[cfg(target_os = "windows")]
                win_ll_hook::uninstall();
                if let Some(gpu) = &mut self.gpu {
                    gpu.close_all_terminals();
                }
                self.release_forwarded_input();
                event_loop.exit();
            }
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        match event {
            WindowEvent::CloseRequested => {
                if self.disconnecting {
                    #[cfg(target_os = "windows")]
                    win_ll_hook::uninstall();
                    self.release_forwarded_input();
                    event_loop.exit();
                } else {
                    self.open_disconnect_confirm(event_loop, true);
                }
            }
            WindowEvent::Focused(false) => {
                self.window_focused = false;
                if let Some(gpu) = &mut self.gpu {
                    gpu.window_focused = false;
                    if let Some(term) = gpu.active_terminal_mut() {
                        term.on_blur();
                        gpu.render_current();
                    }
                }
                if self.fab_drag.take().is_some() {
                    if let Some(gpu) = &mut self.gpu {
                        gpu.overlay_state.fullscreen_fab_dragging = false;
                        gpu.overlay_state.dirty = true;
                    }
                }
                self.wheel_accum_x = 0.0;
                self.wheel_accum_y = 0.0;
                #[cfg(target_os = "windows")]
                win_ll_hook::on_focus_changed(false);
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::WindowBlurred);
                }
                self.release_forwarded_input();
                if self.relative_mouse {
                    self.set_relative_mouse(event_loop, false);
                    if let Some(gpu) = &mut self.gpu {
                        gpu.overlay_state.relative_mouse = false;
                        gpu.overlay_state.dirty = true;
                    }
                }
                self.show_local_default_cursor();
            }
            WindowEvent::Focused(true) => {
                self.window_focused = true;
                let term_active = if let Some(gpu) = &mut self.gpu {
                    gpu.window_focused = true;
                    let active = gpu.active_terminal_id.is_some();
                    gpu.window.set_ime_allowed(active);
                    if let Some(term) = gpu.active_terminal_mut() {
                        term.dirty = true;
                    }
                    active
                } else {
                    false
                };
                #[cfg(target_os = "windows")]
                {
                    let modal_open = self
                        .gpu
                        .as_ref()
                        .is_some_and(|g| g.overlay_state.confirm_disconnect_open)
                        || term_active;
                    self.prefer_native_system_cursor =
                        win32_viewport::viewer_uses_custom_cursor_style();
                    if let Some(gpu) = &mut self.gpu {
                        win_ll_hook::start_for_window(
                            &gpu.window,
                            &self.input_tx,
                            self.proxy.as_ref(),
                        );
                        let cap_on = win_ll_hook::is_capture_enabled();
                        if gpu.overlay_state.sys_key_grab != cap_on {
                            gpu.overlay_state.sys_key_grab = cap_on;
                            gpu.overlay_state.dirty = true;
                        }
                    }
                    win_ll_hook::on_focus_changed_with_modal(true, modal_open);
                }
                if term_active {
                    if let Some(gpu) = &mut self.gpu {
                        gpu.render_current();
                    }
                }
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(ViewportAction::WindowFocused);
                }
                let _ = self.sync_minimized_state(event_loop, None);
                if !term_active {
                    self.sync_cursor_inside_video(event_loop);
                }
            }
            WindowEvent::Occluded(occluded) => {
                let _ =
                    self.sync_minimized_state(event_loop, if occluded { None } else { Some(false) });
            }
            WindowEvent::Resized(new_size) => {
                let is_zero = new_size.width == 0 || new_size.height == 0;
                if self.sync_minimized_state(event_loop, if is_zero { Some(true) } else { None }) {
                    return;
                }
                let effective_size = self
                    .gpu
                    .as_ref()
                    .map(|g| g.live_client_size())
                    .filter(|s| s.width > 0 && s.height > 0)
                    .unwrap_or(new_size);
                if effective_size.width == 0 || effective_size.height == 0 {
                    return;
                }
                if let Some(gpu) = &mut self.gpu {
                    gpu.resize(effective_size);
                }
                let mut newest = None;
                if let Some(q) = &self.latest_frame {
                    while let Some(planes) = q.take_latest() {
                        if let Some(stale) = newest.replace(planes) {
                            q.recycle(stale);
                        }
                    }
                }
                if let Some(planes) = newest {
                    self.present_decoded_frame(event_loop, planes);
                    if let Some(gpu) = &mut self.gpu {
                        if gpu.active_terminal_id.is_some() {
                            gpu.render_current();
                        }
                    }
                } else if let Some(gpu) = &mut self.gpu {
                    gpu.render_current();
                }
                self.apply_scaled_cursor(event_loop);
                self.report_surface_size(effective_size);
            }
            WindowEvent::ScaleFactorChanged { .. } => {
                let live_size = self.gpu.as_ref().map(|g| g.live_client_size());
                if let (Some(gpu), Some(sz)) = (&mut self.gpu, live_size) {
                    gpu.resize(sz);
                    gpu.render_current();
                }
                self.apply_scaled_cursor(event_loop);
                if let Some(sz) = live_size {
                    self.report_surface_size(sz);
                }
            }
            WindowEvent::DroppedFile(path) => {
                self.forward_dropped_files(vec![path], self.last_cursor_pos);
            }
            WindowEvent::RedrawRequested => {
                if self.sync_minimized_state(event_loop, None) {
                    return;
                }
                let term_active = self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.active_terminal_id.is_some());
                if term_active {
                    if let Some(gpu) = &mut self.gpu {
                        gpu.render_current();
                    }
                } else {
                    // Drain to the single freshest decoded 4K frame (recycling any older intermediate
                    // frame without wasting PCIe upload bandwidth) and present once per WM_PAINT.
                    let mut newest = None;
                    if let Some(q) = &self.latest_frame {
                        while let Some(planes) = q.take_latest() {
                            if let Some(stale) = newest.replace(planes) {
                                q.recycle(stale);
                            }
                        }
                    }
                    if let Some(planes) = newest {
                        self.present_decoded_frame(event_loop, planes);
                    } else if let Some(gpu) = &mut self.gpu {
                        gpu.render_current();
                    }
                }
                self.refresh_cursor_over_ui(event_loop);
            }
            WindowEvent::ModifiersChanged(new_mods) => {
                self.modifiers = new_mods.state();
            }
            WindowEvent::CursorMoved { position, .. } => {
                self.last_cursor_pos = Some(position);
                if let Some(mut drag) = self.fab_drag {
                    let dx = position.x - drag.press_pos.x;
                    let dy = position.y - drag.press_pos.y;
                    if !drag.moved && dx.hypot(dy) >= 5.0 {
                        drag.moved = true;
                        if let Some(gpu) = &mut self.gpu {
                            gpu.overlay_state.open_popover = None;
                            gpu.overlay_state.fullscreen_fab_dragging = true;
                        }
                    }
                    self.fab_drag = Some(drag);
                    if drag.moved {
                        if let Some(gpu) = &mut self.gpu {
                            let nx = (drag.start_fab_x + dx).round().max(0.0) as u32;
                            let ny = (drag.start_fab_y + dy).round().max(0.0) as u32;
                            gpu.overlay_state.set_fullscreen_fab_pos(nx, ny);
                            gpu.overlay_state.hover_pos = Some((
                                position.x.max(0.0).round() as u32,
                                position.y.max(0.0).round() as u32,
                            ));
                            gpu.overlay_state.dirty = true;
                            gpu.window.request_redraw();
                        }
                        self.cursor_over_ui = true;
                        self.apply_native_cursor_icon(CursorIcon::Move);
                    }
                    return;
                }
                if self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.overlay_state.confirm_disconnect_open)
                {
                    if let Some(gpu) = &mut self.gpu {
                        let new_hover = Some((
                            position.x.max(0.0).round() as u32,
                            position.y.max(0.0).round() as u32,
                        ));
                        let prev_idx = gpu.overlay_state.hover_pos.and_then(|(hx, hy)| {
                            gpu.overlay_state
                                .hovered_hit_index(f64::from(hx), f64::from(hy))
                        });
                        let next_idx = new_hover.and_then(|(hx, hy)| {
                            gpu.overlay_state
                                .hovered_hit_index(f64::from(hx), f64::from(hy))
                        });
                        gpu.overlay_state.hover_pos = new_hover;
                        if prev_idx != next_idx {
                            gpu.overlay_state.dirty = true;
                            gpu.window.request_redraw();
                        }
                    }
                    self.cursor_over_ui = true;
                    self.show_local_default_cursor();
                    return;
                }
                if self.relative_mouse {
                    if let Some(gpu) = &self.gpu {
                        if gpu.overlay_state.view_only {
                            return;
                        }
                        let size = gpu.window.inner_size();
                        let cx = f64::from(size.width) / 2.0;
                        let cy = f64::from(size.height) / 2.0;
                        let dx = (position.x - cx).round();
                        let dy = (position.y - cy).round();
                        if dx != 0.0 || dy != 0.0 {
                            let _ = self.input_tx.send(InputEvent::MouseMoveRelative {
                                dx: dx.clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16,
                                dy: dy.clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16,
                            });
                            let _ = gpu
                                .window
                                .set_cursor_position(PhysicalPosition::new(cx, cy));
                        }
                    }
                    return;
                }
                if let Some(dir) = self.resize_direction_at(position) {
                    if let Some(gpu) = &mut self.gpu {
                        if gpu.overlay_state.hover_pos.take().is_some() {
                            gpu.overlay_state.dirty = true;
                            gpu.window.request_redraw();
                        }
                    }
                    self.cursor_over_ui = true;
                    self.apply_native_cursor_icon(resize_cursor_icon(dir));
                    return;
                }
                if let Some(gpu) = &mut self.gpu {
                    let top_px = gpu.top_bar_px();
                    let track_hover = position.y <= f64::from(top_px)
                        || gpu.overlay_state.is_fullscreen
                        || gpu.overlay_state.open_popover.is_some()
                        || gpu.overlay_state.show_files;
                    let new_hover = if track_hover {
                        Some((
                            position.x.max(0.0).round() as u32,
                            position.y.max(0.0).round() as u32,
                        ))
                    } else {
                        None
                    };
                    let prev_idx = gpu.overlay_state.hover_pos.and_then(|(hx, hy)| {
                        gpu.overlay_state
                            .hovered_hit_index(f64::from(hx), f64::from(hy))
                    });
                    let next_idx = new_hover.and_then(|(hx, hy)| {
                        gpu.overlay_state
                            .hovered_hit_index(f64::from(hx), f64::from(hy))
                    });
                    gpu.overlay_state.hover_pos = new_hover;
                    if prev_idx != next_idx {
                        gpu.overlay_state.dirty = true;
                        gpu.window.request_redraw();
                    }
                }
                if let Some(gpu) = &mut self.gpu {
                    if matches!(
                        gpu.effective_scale_mode(),
                        Some(DisplayScaleMode::Original100 | DisplayScaleMode::Zoom150)
                    ) {
                        let top_px = gpu.top_bar_px();
                        let top_f = f64::from(top_px);
                        let rect = gpu.present_rect();
                        let sw = f64::from(gpu.surface_width().max(1));
                        let ch = f64::from(gpu.surface_height().saturating_sub(top_px).max(1));
                        let pan_x = if rect.w > sw {
                            (position.x / sw).clamp(0.0, 1.0) * (rect.w - sw)
                        } else {
                            0.0
                        };
                        let pan_y = if rect.h > ch {
                            ((position.y - top_f) / ch).clamp(0.0, 1.0) * (rect.h - ch)
                        } else {
                            0.0
                        };
                        gpu.set_pan_deferred(pan_x, pan_y);
                    }
                }
                let over_ui = self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.overlay_state.point_over_ui(position.x, position.y));
                if self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.active_terminal_id.is_some())
                {
                    let term_dragging = self.gpu.as_ref().and_then(|g| g.active_terminal()).is_some_and(
                        |t| t.is_dragging_scrollbar() || t.is_selecting(),
                    );
                    self.cursor_over_ui = over_ui && !term_dragging;
                    if over_ui && !term_dragging {
                        self.show_local_default_cursor();
                    } else {
                        let mods = self.modifiers;
                        let term_res = if let Some(gpu) = &mut self.gpu {
                            let top_px = gpu.top_bar_px();
                            let cy = position.y - f64::from(top_px);
                            if cy >= 0.0 || term_dragging {
                                gpu.active_terminal_mut()
                                    .map(|t| t.handle_cursor_moved(position.x, cy.max(0.0), mods))
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some((out, icon)) = term_res {
                            self.apply_native_cursor_icon(icon);
                            self.apply_terminal_ui_outcome(event_loop, out);
                        }
                    }
                    return;
                }
                // Transmit mouse coordinates immediately at 0.00 ms BEFORE any GPU render or UI work.
                if let Some(((nx, ny), inside)) =
                    self.gpu.as_ref().map(|g| g.map_window_pos_to_norm(position))
                {
                    let was_inside = self.cursor_in_video;
                    if (((inside || was_inside) && !over_ui) || self.forwarded_buttons != 0)
                        && !self.gpu.as_ref().is_some_and(|g| g.overlay_state.view_only)
                        && (nx, ny) != self.last_norm_pos
                    {
                        self.last_norm_pos = (nx, ny);
                        if let Some(fast) = self
                            .fast_move
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .as_ref()
                        {
                            fast(nx, ny);
                        } else {
                            let _ = self
                                .input_tx
                                .send(InputEvent::MouseMove { norm_x: nx, norm_y: ny });
                        }
                    }
                    if inside != was_inside {
                        self.cursor_in_video = inside;
                        if inside {
                            self.apply_scaled_cursor(event_loop);
                        } else {
                            self.show_local_default_cursor();
                        }
                    }
                }
                self.refresh_cursor_over_ui(event_loop);
            }
            WindowEvent::CursorEntered { .. } => {
                self.sync_cursor_inside_video(event_loop);
            }
            WindowEvent::CursorLeft { .. } => {
                self.cursor_over_ui = false;
                if let Some(gpu) = &mut self.gpu {
                    if gpu.overlay_state.hover_pos.take().is_some() {
                        gpu.overlay_state.dirty = true;
                        gpu.window.request_redraw();
                    }
                }
                if self.cursor_in_video {
                    self.cursor_in_video = false;
                    self.show_local_default_cursor();
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let pressed = state == ElementState::Pressed;
                let mapped = match button {
                    MouseButton::Left => Some(MouseButtonKind::Left),
                    MouseButton::Right => Some(MouseButtonKind::Right),
                    MouseButton::Middle => Some(MouseButtonKind::Middle),
                    MouseButton::Back => Some(MouseButtonKind::Back),
                    MouseButton::Forward => Some(MouseButtonKind::Forward),
                    MouseButton::Other(_) => None,
                };
                let modal_open = self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.overlay_state.confirm_disconnect_open);
                if let Some(kind) = mapped {
                    if !pressed && kind == MouseButtonKind::Left {
                        if let Some(drag) = self.fab_drag.take() {
                            if let Some(gpu) = &mut self.gpu {
                                gpu.overlay_state.fullscreen_fab_dragging = false;
                                gpu.overlay_state.dirty = true;
                                if drag.moved {
                                    gpu.render_current();
                                }
                            }
                            if !drag.moved {
                                self.handle_overlay_click(
                                    event_loop,
                                    overlay::OverlayClick::TogglePopover(
                                        overlay::OverlayPopover::Control,
                                    ),
                                );
                            } else {
                                self.refresh_cursor_over_ui(event_loop);
                            }
                            return;
                        }
                    }
                    if pressed && kind == MouseButtonKind::Left && !self.relative_mouse {
                        if let Some(pos) = self.last_cursor_pos {
                            if !modal_open {
                                if let Some(dir) = self.resize_direction_at(pos) {
                                    self.release_forwarded_input();
                                    if let Some(gpu) = &self.gpu {
                                        let _ = gpu.window.drag_resize_window(dir);
                                    }
                                    return;
                                }
                            }
                            let click = self
                                .gpu
                                .as_ref()
                                .and_then(|g| g.overlay_state.hit_test(pos.x, pos.y));
                            if let Some(overlay::OverlayClick::FullscreenFab) = click {
                                self.release_forwarded_input();
                                if let Some(gpu) = &self.gpu {
                                    let (rx, ry, _, _) = gpu.overlay_state.fullscreen_fab_rect;
                                    self.fab_drag = Some(FabDragState {
                                        press_pos: pos,
                                        start_fab_x: f64::from(rx),
                                        start_fab_y: f64::from(ry),
                                        moved: false,
                                    });
                                }
                                return;
                            }
                            if let Some(act) = click {
                                self.handle_overlay_click(event_loop, act);
                                return;
                            }
                            let mut closed_popover = false;
                            if let Some(gpu) = &mut self.gpu {
                                if gpu.overlay_state.open_popover.is_some() {
                                    gpu.overlay_state.open_popover = None;
                                    gpu.overlay_state.dirty = true;
                                    gpu.render_current();
                                    closed_popover = true;
                                }
                            }
                            if closed_popover {
                                self.refresh_cursor_over_ui(event_loop);
                                return;
                            }
                        }
                    }
                    if modal_open {
                        return;
                    }
                    if pressed
                        && !self.relative_mouse
                        && self.last_cursor_pos.is_some_and(|pos| {
                            self.gpu
                                .as_ref()
                                .is_some_and(|g| g.overlay_state.point_over_ui(pos.x, pos.y))
                        })
                    {
                        return;
                    }
                    if self
                        .gpu
                        .as_ref()
                        .is_some_and(|g| g.active_terminal_id.is_some())
                    {
                        if let Some(pos) = self.last_cursor_pos {
                            let mods = self.modifiers;
                            let out = if let Some(gpu) = &mut self.gpu {
                                let top_px = gpu.top_bar_px();
                                let cy = pos.y - f64::from(top_px);
                                if cy >= 0.0 || state == ElementState::Released {
                                    gpu.active_terminal_mut().map(|t| {
                                        t.handle_mouse_input(
                                            state,
                                            button,
                                            pos.x,
                                            cy.max(0.0),
                                            mods,
                                        )
                                    })
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if let Some(outcome) = out {
                                self.apply_terminal_ui_outcome(event_loop, outcome);
                            }
                        }
                        return;
                    }
                    let bit = button_bit(kind);
                    if pressed {
                        if !self.cursor_in_video {
                            self.sync_cursor_inside_video(event_loop);
                        }
                        // Clicks on the bars around the remote picture are not forwarded.
                        if !self.cursor_in_video {
                            return;
                        }
                        if self.gpu.as_ref().is_some_and(|g| g.overlay_state.view_only) {
                            return;
                        }
                        self.forwarded_buttons |= bit;
                    } else {
                        // Only release buttons whose press reached the Host (drags may end over the bars).
                        if self.forwarded_buttons & bit == 0 {
                            return;
                        }
                        self.forwarded_buttons &= !bit;
                    }
                    let (nx, ny) = self.last_norm_pos;
                    let _ = self.input_tx.send(InputEvent::MouseButton {
                        button: kind,
                        pressed,
                        norm_x: nx,
                        norm_y: ny,
                    });
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                if self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.overlay_state.confirm_disconnect_open)
                {
                    return;
                }
                if !self.relative_mouse {
                    if let (Some(pos), Some(gpu)) = (self.last_cursor_pos, &mut self.gpu) {
                        if gpu.overlay_state.open_popover
                            == Some(overlay::OverlayPopover::TerminalFont)
                        {
                            let (fx, fy, fw, fh) = gpu.overlay_state.terminal_font_popover_rect;
                            if fw > 0
                                && fh > 0
                                && pos.x >= f64::from(fx)
                                && pos.x < f64::from(fx + fw)
                                && pos.y >= f64::from(fy)
                                && pos.y < f64::from(fy + fh)
                            {
                                let scroll_lines: f64 = match delta {
                                    MouseScrollDelta::LineDelta(_, ly) => f64::from(ly) * 2.0,
                                    MouseScrollDelta::PixelDelta(px) => px.y / 22.0,
                                };
                                let step = scroll_lines.round() as i32;
                                if step != 0 {
                                    let total =
                                        1usize + gpu.overlay_state.terminal_mono_fonts.len();
                                    let vis = gpu.overlay_state.terminal_font_visible_rows.max(1);
                                    let max_off = total.saturating_sub(vis);
                                    let cur = gpu.overlay_state.terminal_font_scroll;
                                    let next = if step > 0 {
                                        cur.saturating_sub(step as usize)
                                    } else {
                                        cur.saturating_add(step.unsigned_abs() as usize)
                                            .min(max_off)
                                    };
                                    if next != cur {
                                        gpu.overlay_state.terminal_font_scroll = next;
                                        gpu.overlay_state.dirty = true;
                                        gpu.render_current();
                                    }
                                }
                                return;
                            }
                        }
                        if gpu.overlay_state.show_files {
                            let (dx, dy, dw, dh) = gpu.overlay_state.file_drawer_rect;
                            if dw > 0
                                && dh > 0
                                && pos.x >= f64::from(dx)
                                && pos.x < f64::from(dx + dw)
                                && pos.y >= f64::from(dy)
                                && pos.y < f64::from(dy + dh)
                            {
                                let scroll_lines: f64 = match delta {
                                    MouseScrollDelta::LineDelta(_, ly) => f64::from(ly) * 3.0,
                                    MouseScrollDelta::PixelDelta(px) => px.y / 18.0,
                                };
                                let step = scroll_lines.round() as i32;
                                if step != 0 {
                                    let total = gpu.overlay_state.file_entries.len();
                                    let vis = gpu.overlay_state.file_visible_rows.max(1);
                                    let max_off = total.saturating_sub(vis);
                                    let cur = gpu.overlay_state.file_scroll_offset;
                                    let next = if step > 0 {
                                        cur.saturating_sub(step as usize)
                                    } else {
                                        cur.saturating_add(step.unsigned_abs() as usize).min(max_off)
                                    };
                                    if next != cur {
                                        gpu.overlay_state.file_scroll_offset = next;
                                        gpu.overlay_state.dirty = true;
                                        gpu.render_current();
                                    }
                                }
                                return;
                            }
                        }
                    }
                }
                if !self.relative_mouse
                    && self.last_cursor_pos.is_some_and(|pos| {
                        self.gpu
                            .as_ref()
                            .is_some_and(|g| g.overlay_state.point_over_ui(pos.x, pos.y))
                    })
                {
                    return;
                }
                if self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.active_terminal_id.is_some())
                {
                    let mods = self.modifiers;
                    let out = self
                        .gpu
                        .as_mut()
                        .and_then(|g| g.active_terminal_mut())
                        .map(|t| t.handle_mouse_wheel(delta, mods));
                    if let Some(outcome) = out {
                        self.apply_terminal_ui_outcome(event_loop, outcome);
                    }
                    return;
                }
                if !self.cursor_in_video {
                    self.sync_cursor_inside_video(event_loop);
                }
                if !self.cursor_in_video {
                    return;
                }
                let scale_factor = self
                    .gpu
                    .as_ref()
                    .map(|g| g.window.scale_factor())
                    .unwrap_or(1.0);
                let (dx, dy) = accumulate_wheel_delta(
                    delta,
                    scale_factor,
                    &mut self.wheel_accum_x,
                    &mut self.wheel_accum_y,
                );
                if (dx != 0 || dy != 0)
                    && !self.gpu.as_ref().is_some_and(|g| g.overlay_state.view_only)
                {
                    let _ = self
                        .input_tx
                        .send(InputEvent::MouseWheel { delta_x: dx, delta_y: dy });
                }
            }
            WindowEvent::Ime(ime) => {
                let out = self
                    .gpu
                    .as_mut()
                    .and_then(|g| g.active_terminal_mut())
                    .map(|t| t.handle_ime(ime));
                if let Some(outcome) = out {
                    self.apply_terminal_ui_outcome(event_loop, outcome);
                }
            }
            WindowEvent::KeyboardInput { event, .. } => {
                if self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.overlay_state.confirm_disconnect_open)
                {
                    if !event.repeat && event.state == ElementState::Pressed {
                        match event.physical_key {
                            PhysicalKey::Code(KeyCode::Escape) => {
                                self.handle_overlay_click(
                                    event_loop,
                                    overlay::OverlayClick::CancelDisconnect,
                                );
                            }
                            PhysicalKey::Code(KeyCode::Enter | KeyCode::NumpadEnter) => {
                                self.handle_overlay_click(
                                    event_loop,
                                    overlay::OverlayClick::ConfirmDisconnect,
                                );
                            }
                            _ => {}
                        }
                    }
                    return;
                }
                if self
                    .gpu
                    .as_ref()
                    .is_some_and(|g| g.active_terminal_id.is_some())
                {
                    // Allow seamless `Ctrl+Alt+]` multi-device cycling and `Ctrl+Alt+F` fullscreen
                    // toggle even while focused inside an embedded terminal; route every other key
                    // and terminal shortcut directly to the embedded VT100 terminal.
                    if !event.repeat
                        && event.state == ElementState::Pressed
                        && self.modifiers.control_key()
                        && self.modifiers.alt_key()
                    {
                        if let PhysicalKey::Code(
                            code @ (KeyCode::BracketRight | KeyCode::KeyF),
                        ) = event.physical_key
                        {
                            if self.dispatch_local_hotkey(
                                event_loop,
                                code,
                                self.modifiers.shift_key(),
                            ) {
                                return;
                            }
                        }
                    }
                    let mods = self.modifiers;
                    let out = self
                        .gpu
                        .as_mut()
                        .and_then(|g| g.active_terminal_mut())
                        .map(|t| t.handle_keyboard(&event, mods));
                    if let Some(outcome) = out {
                        self.apply_terminal_ui_outcome(event_loop, outcome);
                    }
                    return;
                }
                // Only suppress OS key-repeat for pure modifier keys; forward repeat presses for
                // arrows, Backspace, Delete, and normal keys because Win32 SendInput on the Host
                // does not generate hardware typematic auto-repeat.
                let is_modifier_key = matches!(
                    event.physical_key,
                    PhysicalKey::Code(
                        KeyCode::ControlLeft
                            | KeyCode::ControlRight
                            | KeyCode::ShiftLeft
                            | KeyCode::ShiftRight
                            | KeyCode::AltLeft
                            | KeyCode::AltRight
                            | KeyCode::SuperLeft
                            | KeyCode::SuperRight
                    )
                );
                if event.repeat && is_modifier_key {
                    return;
                }
                // Local viewport hotkeys: Ctrl+Alt+S (scale), Ctrl+Alt+R (resolution),
                // Ctrl+Alt+F (fullscreen), Ctrl+Alt+M / 1..9 (monitor), Ctrl+Alt+A (mute audio),
                // Ctrl+Alt+H (status), Ctrl+Alt+V (VDD), Ctrl+Alt+Shift+Z/Q.
                if !event.repeat
                    && event.state == ElementState::Pressed
                    && self.modifiers.control_key()
                    && self.modifiers.alt_key()
                {
                    if let PhysicalKey::Code(code) = event.physical_key {
                        if self.dispatch_local_hotkey(event_loop, code, self.modifiers.shift_key()) {
                            return;
                        }
                    }
                }
                #[cfg(target_os = "windows")]
                let resolved_sc: Option<(u16, bool)> = {
                    use winit::platform::scancode::PhysicalKeyExtScancode;
                    event
                        .physical_key
                        .to_scancode()
                        .map(|raw_sc| {
                            let force_ext = matches!(
                                event.physical_key,
                                PhysicalKey::Code(
                                    KeyCode::ArrowLeft
                                        | KeyCode::ArrowRight
                                        | KeyCode::ArrowUp
                                        | KeyCode::ArrowDown
                                        | KeyCode::Insert
                                        | KeyCode::Delete
                                        | KeyCode::Home
                                        | KeyCode::End
                                        | KeyCode::PageUp
                                        | KeyCode::PageDown
                                        | KeyCode::SuperLeft
                                        | KeyCode::SuperRight
                                        | KeyCode::ControlRight
                                        | KeyCode::AltRight
                                        | KeyCode::NumpadDivide
                                        | KeyCode::NumLock
                                        | KeyCode::ContextMenu
                                )
                            );
                            let extended = force_ext || (raw_sc & 0xE000) != 0 || raw_sc > 0x7F;
                            ((raw_sc & 0xFF) as u16, extended)
                        })
                        .or_else(|| physical_key_to_ps2_set1(event.physical_key, false))
                };
                #[cfg(not(target_os = "windows"))]
                let resolved_sc: Option<(u16, bool)> =
                    physical_key_to_ps2_set1(event.physical_key, self.mac_swap_cmd_ctrl);

                if let Some((scan_code, extended)) = resolved_sc {
                    // Never forward or log synthetic unassigned scancode `0x00` (such as Win32
                    // `VK_NONAME` / `0xE8` local Start-Menu masks) to the remote Host: injecting
                    // `0x00` between `LWin Down` and `LWin Up` cancels lone `Win` taps on Host!
                    if scan_code == 0 {
                        return;
                    }
                    #[cfg(target_os = "windows")]
                    {
                        // Lock keys (`CapsLock`/`NumLock`/`ScrollLock`) are forwarded to Host AND
                        // passed through `CallNextHookEx` by `WH_KEYBOARD_LL` so local LEDs stay
                        // accurate; skip the duplicate `winit` delivery whenever the hook is active.
                        let is_lock_key = matches!(
                            event.physical_key,
                            PhysicalKey::Code(
                                KeyCode::CapsLock | KeyCode::NumLock | KeyCode::ScrollLock
                            )
                        );
                        if win_ll_hook::is_hook_active()
                            && (is_lock_key
                                || win_ll_hook::is_scancode_latched(scan_code, extended)
                                || (event.state == ElementState::Pressed
                                    && matches!(
                                        event.physical_key,
                                        PhysicalKey::Code(code) if win_ll_hook::is_modifier_latched(code)
                                    )))
                        {
                            return;
                        }
                        // Fail-open self-healing fallback: Win32 ONLY delivers non-lock keys to
                        // `winit::WindowEvent::KeyboardInput` while focused if `WH_KEYBOARD_LL`
                        // was silently detached by Windows (`LowLevelHooksTimeout`) or preempted
                        // by another app's hook.
                        // CRITICAL: On `Win` Press, mask local Start Menu via silent `0xE8` and
                        // let `winit` forward BOTH Press AND Release; ONLY re-pin `WH_KEYBOARD_LL`
                        // AFTER Release so a refreshed hook NEVER swallows `Win Up` mid-tap!
                        if win_ll_hook::is_grabbing() && !is_lock_key {
                            let is_win = matches!(
                                event.physical_key,
                                PhysicalKey::Code(KeyCode::SuperLeft | KeyCode::SuperRight)
                            );
                            if event.state == ElementState::Pressed {
                                win_ll_hook::note_winit_key_leak_once(scan_code, extended);
                                if is_win {
                                    win_ll_hook::mask_local_win_without_rehook();
                                }
                            } else {
                                win_ll_hook::request_rehook_if_idle();
                            }
                        }
                    }
                    let pressed = event.state == ElementState::Pressed;
                    let key = (scan_code, extended);
                    let was_held = self.held_keys.contains(&key);
                    if pressed {
                        if self.gpu.as_ref().is_some_and(|g| g.overlay_state.view_only) {
                            return;
                        }
                        if !was_held {
                            self.held_keys.push(key);
                        }
                    } else if was_held {
                        self.held_keys.retain(|&k| k != key);
                    } else {
                        // Release of a key whose press never reached the Host
                        // (e.g. already released on focus loss): nothing to undo.
                        return;
                    }
                    let _ = self.input_tx.send(InputEvent::KeyScanCode {
                        scan_code,
                        extended,
                        pressed,
                    });
                }
            }
            _ => {}
        }
    }
}

pub type ViewportProxy = EventLoopProxy<ViewportEvent>;

/// Creates an EventLoop + proxy pair for running the hardware-accelerated remote viewport.
pub fn build_viewport_loop() -> anyhow::Result<(EventLoop<ViewportEvent>, ViewportProxy)> {
    #[cfg(target_os = "windows")]
    let event_loop = {
        use winit::event_loop::DeviceEvents;
        use winit::platform::windows::EventLoopBuilderExtWindows;
        let el = EventLoop::<ViewportEvent>::with_user_event()
            .with_any_thread(true)
            .build()?;
        // CRITICAL (Windows): `winit 0.30` implicitly calls `RegisterRawInputDevices` for
        // `HID_USAGE_GENERIC_KEYBOARD` (`RIDEV_DEVNOTIFY`) inside `EventLoop::build()`. On
        // Windows 10/11 systems with input/security filter drivers (e.g. Huorong `hrdevmon` /
        // `sysdiag`), holding a keyboard Raw Input registration causes ALL `WH_KEYBOARD_LL`
        // hooks across the OS to be silently bypassed whenever our window is foreground
        // (`ll_calls == 0`), breaking `Alt+Tab` and `Win` interception. AetherDesk never uses
        // `winit::event::DeviceEvent`, so immediately unregister Raw Input (`RIDEV_REMOVE`).
        el.listen_device_events(DeviceEvents::Never);
        el
    };
    #[cfg(not(target_os = "windows"))]
    let event_loop = EventLoop::<ViewportEvent>::with_user_event().build()?;

    let proxy = event_loop.create_proxy();
    Ok((event_loop, proxy))
}

/// Channels the viewport reports user activity on.
pub struct ViewportSinks {
    /// Keyboard and mouse input for the Host.
    pub input: UnboundedSender<InputEvent>,
    /// Files/folders dropped onto the viewport window with exact remote drop coordinates.
    pub dropped_files: Option<UnboundedSender<DroppedFileBatch>>,
    /// Window surface size in physical pixels, sent when the window opens and after every resize.
    pub surface_size: Option<UnboundedSender<(u32, u32)>>,
    /// Live hotkey actions triggered from the viewport (`Ctrl+Alt+R`, `Ctrl+Alt+S`).
    pub actions: Option<UnboundedSender<ViewportAction>>,
    /// Initial display scaling mode selected in Launcher / CLI.
    pub initial_scale: DisplayScaleMode,
    /// Optional latest-frame drop-oldest queue used by `ViewportEvent::FrameAvailable`.
    pub latest_frame: Option<LatestFrameQueue>,
    /// Optional event-loop proxy used by the disconnect confirmation exit failsafe.
    pub proxy: Option<ViewportProxy>,
    /// Late-bound fast path for absolute mouse moves, filled in once the network side exists.
    pub fast_move: FastMoveSlot,
}

/// Callback that sends one absolute mouse position `(norm_x, norm_y)` to the Host immediately.
/// It runs on the UI thread, so it must never block or await.
pub type FastMoveFn = Box<dyn Fn(u16, u16) + Send + Sync>;

/// Reconnect-safe shared slot the network layer updates with a [`FastMoveFn`] whenever a
/// session (or auto-reconnected session) becomes active.
pub type FastMoveSlot = Arc<std::sync::RwLock<Option<FastMoveFn>>>;

/// Runs the viewport window on the current thread. `initial_w` / `initial_h` are the Host desktop
/// size in physical pixels; they decide the initial window size.
pub fn run_viewport_blocking(
    event_loop: EventLoop<ViewportEvent>,
    title_prefix: String,
    initial_w: u32,
    initial_h: u32,
    sinks: ViewportSinks,
) -> anyhow::Result<()> {
    let mut app = ViewportApp {
        window_title_prefix: title_prefix,
        initial_w,
        initial_h,
        scale_mode: sinks.initial_scale,
        gpu: None,
        latest_frame: sinks.latest_frame,
        input_tx: sinks.input,
        file_drop_tx: sinks.dropped_files,
        surface_size_tx: sinks.surface_size,
        action_tx: sinks.actions,
        last_norm_pos: (32768, 32768),
        last_cursor_pos: None,
        cached_cursor: None,
        cursor_shape_cache: LruCursorShapeCache::with_capacity(
            aether_proto::CURSOR_SHAPE_CACHE_CAPACITY,
        ),
        #[cfg(not(target_os = "windows"))]
        hw_cursor_cache: HashMap::new(),
        #[cfg(target_os = "windows")]
        win32_cursor_cache: HashMap::new(),
        #[cfg(target_os = "windows")]
        active_win32_cursor: None,
        hw_cursor_order: std::collections::VecDeque::new(),
        last_applied_cursor_key: None,
        last_applied_native_icon: None,
        prefer_native_system_cursor: {
            #[cfg(target_os = "windows")]
            {
                win32_viewport::viewer_uses_custom_cursor_style()
            }
            #[cfg(not(target_os = "windows"))]
            {
                false
            }
        },
        force_cursor_visible: matches!(
            std::env::var("AETHER_FORCE_CURSOR_VISIBLE")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes" | "on"
        ),
        logged_raw_remote_vis: None,
        last_cursor_refresh_req_at: None,
        cursor_in_video: false,
        cursor_over_ui: false,
        remote_cursor_visible: true,
        local_cursor_hidden: false,
        window_focused: true,
        window_minimized: false,
        last_terminal_overlay_session: None,
        forwarded_buttons: 0,
        held_keys: Vec::new(),
        modifiers: ModifiersState::empty(),
        relative_mouse: false,
        #[cfg(not(target_os = "windows"))]
        mac_swap_cmd_ctrl: {
            #[cfg(target_os = "macos")]
            {
                parse_mac_swap_cmd_ctrl_env(std::env::var("AETHER_MAC_SWAP_CMD_CTRL").ok().as_deref())
            }
            #[cfg(not(target_os = "macos"))]
            {
                false
            }
        },
        disconnecting: false,
        last_titlebar_click: None,
        fab_drag: None,
        proxy: sinks.proxy,
        pending_toolbar_event: None,
        pending_session_tabs_event: None,
        pending_host_shells_events: Vec::new(),
        wheel_accum_x: 0.0,
        wheel_accum_y: 0.0,
        fast_move: sinks.fast_move,
    };
    tracing::info!(
        "Viewer cursor config: prefer_native_system_cursor={}, force_cursor_visible={}",
        app.prefer_native_system_cursor,
        app.force_cursor_visible
    );
    event_loop.run_app(&mut app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{fit_present_rect, resample_params, PresentRect, CAS_STRENGTH};

    fn rect(integer_scale: bool) -> PresentRect {
        PresentRect {
            x: 0.0,
            y: 0.0,
            w: 1.0,
            h: 1.0,
            integer_scale,
            sharpen: 0.0,
        }
    }

    #[test]
    fn test_lru_cursor_shape_cache_survives_animated_spinner_without_losing_arrow_or_ibeam() {
        use crate::{CachedRemoteCursor, LruCursorShapeCache};
        let mut cache = LruCursorShapeCache::with_capacity(aether_proto::CURSOR_SHAPE_CACHE_CAPACITY);
        let dummy = |tag: u8| CachedRemoteCursor {
            rgba: vec![tag, 0, 0, 255],
            width: 1,
            height: 1,
            hotspot_x: 0,
            hotspot_y: 0,
        };
        let arrow = [1u8; 32];
        let ibeam = [2u8; 32];
        let hand = [3u8; 32];
        assert!(cache.insert(arrow, dummy(1)).is_none());
        assert!(cache.insert(ibeam, dummy(2)).is_none());
        assert!(cache.insert(hand, dummy(3)).is_none());

        // Simulate 72 distinct animated busy-spinner frames (`aero_busy.ani` + `aero_working.ani`),
        // which previously triggered `cursor_shape_cache.clear()` at 32 and permanently froze the cursor!
        for frame in 10u8..82u8 {
            let mut h = [0u8; 32];
            h[0] = frame;
            cache.insert(h, dummy(frame));
        }

        // Returning to Arrow, I-Beam, or Hand via `SelectCursorShape` MUST hit 100% cleanly!
        assert_eq!(cache.select(&ibeam).unwrap().rgba[0], 2);
        assert_eq!(cache.select(&arrow).unwrap().rgba[0], 1);
        assert_eq!(cache.select(&hand).unwrap().rgba[0], 3);

        // Even if 126 more unique shapes arrive AFTER selecting Arrow/I-Beam/Hand, only unreferenced
        // old spinner frames are evicted 1-by-1 while MRU-promoted Hand stays cached!
        for extra in 82u8..208u8 {
            let mut h = [0u8; 32];
            h[0] = extra;
            cache.insert(h, dummy(extra));
        }
        assert_eq!(cache.select(&hand).unwrap().rgba[0], 3);
    }

    #[test]
    fn test_scale_cursor_proportional_pads_to_32_aligned_square_canvas_and_guards_empty() {
        use crate::{
            has_visible_cursor_pixels, scale_cursor_proportional, scaled_cursor_dims,
            CachedRemoteCursor,
        };
        let mut rgba_32 = vec![0u8; 32 * 32 * 4];
        rgba_32[0..4].copy_from_slice(&[255, 80, 160, 255]);
        assert!(has_visible_cursor_pixels(&rgba_32, 32, 32));
        assert!(!has_visible_cursor_pixels(&vec![0u8; 32 * 32 * 4], 32, 32));

        let cur32 = CachedRemoteCursor {
            rgba: rgba_32,
            width: 32,
            height: 32,
            hotspot_x: 4,
            hotspot_y: 6,
        };
        // 4K host (2160) displayed in 1280px tall window -> glyph ~19x19, padded to 32x32!
        let (gw, gh) = scaled_cursor_dims(&cur32, 1280.0, 2160);
        assert_eq!((gw, gh), (19, 19));
        let (padded, cw, ch, hx, hy) = scale_cursor_proportional(&cur32, 1280.0, 2160);
        assert_eq!((cw, ch), (32, 32));
        assert_eq!(padded.len(), 32 * 32 * 4);
        assert!(hx < gw && hy < gh);
        assert!(has_visible_cursor_pixels(&padded, cw, ch));

        // 48x48 custom cursor at 1:1 -> padded to 64x64 square!
        let mut rgba_48 = vec![0u8; 48 * 48 * 4];
        rgba_48[0..4].copy_from_slice(&[10, 200, 50, 255]);
        let cur48 = CachedRemoteCursor {
            rgba: rgba_48,
            width: 48,
            height: 48,
            hotspot_x: 2,
            hotspot_y: 3,
        };
        let (padded48, cw48, ch48, hx48, hy48) = scale_cursor_proportional(&cur48, 1080.0, 1080);
        assert_eq!((cw48, ch48), (64, 64));
        assert_eq!((hx48, hy48), (2, 3));
        assert_eq!(&padded48[0..4], &[10, 200, 50, 255]);

        // 100x100 custom cursor at 1:1 -> padded to 128x128 square!
        let mut rgba_100 = vec![0u8; 100 * 100 * 4];
        rgba_100[0..4].copy_from_slice(&[20, 40, 240, 255]);
        let cur100 = CachedRemoteCursor {
            rgba: rgba_100,
            width: 100,
            height: 100,
            hotspot_x: 10,
            hotspot_y: 12,
        };
        let (_p100, cw100, ch100, _, _) = scale_cursor_proportional(&cur100, 1080.0, 1080);
        assert_eq!((cw100, ch100), (128, 128));
    }

    /// The GPU is absent on CI, so a shader mistake would otherwise only surface as a panic when a
    /// viewer starts.
    #[test]
    fn yuv_present_shader_parses_and_validates() {
        let module = wgpu::naga::front::wgsl::parse_str(include_str!("../shaders/yuv_present.wgsl"))
            .expect("yuv_present.wgsl parses");
        wgpu::naga::valid::Validator::new(
            wgpu::naga::valid::ValidationFlags::all(),
            wgpu::naga::valid::Capabilities::empty(),
        )
        .validate(&module)
        .expect("yuv_present.wgsl validates");
    }

    #[test]
    fn resample_params_pick_filter_by_scale() {
        // Downscale: the area filter handles it.
        assert_eq!(resample_params(&rect(false), 1.5), (0.0, 0.0));
        // 1:1 (also through the nearest sampler): sharpen only.
        assert_eq!(resample_params(&rect(true), 1.0), (CAS_STRENGTH, 0.0));
        assert_eq!(resample_params(&rect(false), 1.05), (CAS_STRENGTH, 0.0));
        // Fractional magnification: bicubic + sharpen.
        assert_eq!(resample_params(&rect(false), 0.67), (CAS_STRENGTH, 1.0));
        // Whole-number magnification stays pixel exact.
        assert_eq!(resample_params(&rect(true), 0.5), (0.0, 0.0));
    }

    #[test]
    fn wheel_accumulator_preserves_subpixel_trackpad_glides_and_scales_by_dpi() {
        use winit::dpi::PhysicalPosition;
        use winit::event::MouseScrollDelta;

        let mut ax = 0.0;
        let mut ay = 0.0;
        // Discrete line scroll still maps 1 line -> 120 Win32 wheel units.
        assert_eq!(
            super::accumulate_wheel_delta(MouseScrollDelta::LineDelta(0.0, -1.0), 1.0, &mut ax, &mut ay),
            (0, -120)
        );
        // Slow trackpad pixel glides (0.4 physical px @ 1.5x DPI = 0.8 wheel units each)
        // must accumulate smoothly instead of truncating to 0 forever.
        let mut total_y = 0i32;
        for _ in 0..5 {
            let (_, dy) = super::accumulate_wheel_delta(
                MouseScrollDelta::PixelDelta(PhysicalPosition::new(0.0, 0.4)),
                1.5,
                &mut ax,
                &mut ay,
            );
            total_y += i32::from(dy);
        }
        assert_eq!(total_y, 4);
    }

    #[test]
    fn physical_key_to_ps2_set1_maps_modifiers_xkb_nav_and_native_codes() {
        use winit::keyboard::{KeyCode, NativeKeyCode, PhysicalKey};

        assert_eq!(
            super::physical_key_to_ps2_set1(PhysicalKey::Code(KeyCode::SuperLeft), false),
            Some((0x5B, true))
        );
        assert_eq!(
            super::physical_key_to_ps2_set1(PhysicalKey::Code(KeyCode::SuperRight), false),
            Some((0x5C, true))
        );
        assert_eq!(
            super::physical_key_to_ps2_set1(PhysicalKey::Code(KeyCode::AltLeft), false),
            Some((0x38, false))
        );
        assert_eq!(
            super::physical_key_to_ps2_set1(PhysicalKey::Code(KeyCode::AltRight), false),
            Some((0x38, true))
        );
        // Linux XKB (`evdev + 8`) extended keys beyond 88
        assert_eq!(
            super::physical_key_to_ps2_set1(PhysicalKey::Unidentified(NativeKeyCode::Xkb(108)), false),
            Some((0x38, true)) // evdev 100 = RightAlt
        );
        assert_eq!(
            super::physical_key_to_ps2_set1(PhysicalKey::Unidentified(NativeKeyCode::Xkb(133)), false),
            Some((0x5B, true)) // evdev 125 = SuperLeft
        );
        assert_eq!(
            super::physical_key_to_ps2_set1(PhysicalKey::Unidentified(NativeKeyCode::Xkb(134)), false),
            Some((0x5C, true)) // evdev 126 = SuperRight
        );
        assert_eq!(
            super::physical_key_to_ps2_set1(PhysicalKey::Unidentified(NativeKeyCode::Xkb(113)), false),
            Some((0x4B, true)) // evdev 105 = ArrowLeft
        );
        // Windows native fallback
        assert_eq!(
            super::physical_key_to_ps2_set1(
                PhysicalKey::Unidentified(NativeKeyCode::Windows(0xE05B)),
                false
            ),
            Some((0x5B, true))
        );
        // macOS Command <-> Ctrl swap
        assert_eq!(
            super::physical_key_to_ps2_set1(PhysicalKey::Unidentified(NativeKeyCode::MacOS(0x37)), true),
            Some((0x1D, false))
        );
    }

    #[test]
    fn test_fit_present_rect_never_overflows_and_stays_symmetric() {
        let cases = [
            (1024, 444, 1920, 1080),
            (1025, 445, 1920, 1080),
            (1920, 1080, 2880, 1920),
            (2880, 1920, 1920, 1080),
            (1279, 719, 1280, 720),
            (2560, 1440, 1920, 1080),
        ];
        for (sw, sh, vw, vh) in cases {
            let rect = fit_present_rect(sw, sh, vw, vh);
            assert!(rect.x >= 0.0 && rect.y >= 0.0, "negative origin for ({sw}x{sh})");
            assert!(
                rect.x + rect.w <= f64::from(sw),
                "right edge overflow: {} + {} > {sw}",
                rect.x,
                rect.w
            );
            assert!(
                rect.y + rect.h <= f64::from(sh),
                "bottom edge overflow: {} + {} > {sh}",
                rect.y,
                rect.h
            );
            let right_gap = f64::from(sw) - (rect.x + rect.w);
            let bottom_gap = f64::from(sh) - (rect.y + rect.h);
            assert!(
                (rect.x - right_gap).abs() <= 1.0,
                "asymmetric horizontal letterbox for ({sw}x{sh}): left={} right={right_gap}",
                rect.x
            );
            assert!(
                (rect.y - bottom_gap).abs() <= 1.0,
                "asymmetric vertical letterbox for ({sw}x{sh}): top={} bottom={bottom_gap}",
                rect.y
            );
        }
    }

    #[test]
    fn test_compute_present_rect_with_top_inset_stays_below_header_bar() {
        use super::{compute_present_rect_with_scale, DisplayScaleMode};
        let top = 36u32;
        let fit = compute_present_rect_with_scale(
            1920,
            1080 + top,
            top,
            1920,
            1080,
            DisplayScaleMode::Fit,
            0.0,
            0.0,
        );
        assert_eq!(fit.x, 0.0);
        assert_eq!(fit.y, f64::from(top));
        assert_eq!(fit.w, 1920.0);
        assert_eq!(fit.h, 1080.0);

        let letterboxed = compute_present_rect_with_scale(
            1920,
            1200,
            top,
            1920,
            1080,
            DisplayScaleMode::Fit,
            0.0,
            0.0,
        );
        assert!(letterboxed.y >= f64::from(top));
        assert!(letterboxed.y + letterboxed.h <= 1200.0);

        let stretch = compute_present_rect_with_scale(
            1280,
            756,
            top,
            1920,
            1080,
            DisplayScaleMode::Stretch,
            0.0,
            0.0,
        );
        assert_eq!(stretch.y, f64::from(top));
        assert_eq!(stretch.h, 720.0);
    }

    #[test]
    fn test_frameless_resize_grip_detects_edges_and_corners_only() {
        use super::compute_resize_direction;
        use winit::window::ResizeDirection as R;
        assert_eq!(compute_resize_direction(2.0, 2.0, 1280.0, 756.0, 1.0), Some(R::NorthWest));
        assert_eq!(compute_resize_direction(1278.0, 2.0, 1280.0, 756.0, 1.0), Some(R::NorthEast));
        assert_eq!(compute_resize_direction(2.0, 754.0, 1280.0, 756.0, 1.0), Some(R::SouthWest));
        assert_eq!(compute_resize_direction(1278.0, 754.0, 1280.0, 756.0, 1.0), Some(R::SouthEast));
        assert_eq!(compute_resize_direction(640.0, 2.0, 1280.0, 756.0, 1.0), Some(R::North));
        assert_eq!(compute_resize_direction(640.0, 754.0, 1280.0, 756.0, 1.0), Some(R::South));
        assert_eq!(compute_resize_direction(2.0, 300.0, 1280.0, 756.0, 1.0), Some(R::West));
        assert_eq!(compute_resize_direction(1278.0, 300.0, 1280.0, 756.0, 1.0), Some(R::East));
        // Interior of top bar buttons (y = 18) and video canvas (y = 300) must NOT trigger resize
        assert_eq!(compute_resize_direction(1260.0, 18.0, 1280.0, 756.0, 1.0), None);
        assert_eq!(compute_resize_direction(640.0, 300.0, 1280.0, 756.0, 1.0), None);
    }

    #[test]
    fn test_fullscreen_scaling_fills_equal_or_integer_multiple_else_preserves_aspect_ratio() {
        use super::{
            compute_present_rect_for_viewport, fullscreen_should_fill_screen, DisplayScaleMode,
        };

        // 1. Exact 1:1 resolution -> full screen, pixel-exact nearest
        let eq = compute_present_rect_for_viewport(
            1920,
            1080,
            0,
            1920,
            1080,
            DisplayScaleMode::Fit,
            true,
            None,
            1.0,
            0.0,
            0.0,
        );
        assert_eq!((eq.x, eq.y, eq.w, eq.h), (0.0, 0.0, 1920.0, 1080.0));
        assert!(eq.integer_scale);

        // 2. Exact 2x integer upscale (1080p remote on 4K local) -> full screen, pixel-exact nearest
        let up2 = compute_present_rect_for_viewport(
            3840,
            2160,
            0,
            1920,
            1080,
            DisplayScaleMode::Fit,
            true,
            None,
            1.0,
            0.0,
            0.0,
        );
        assert_eq!((up2.x, up2.y, up2.w, up2.h), (0.0, 0.0, 3840.0, 2160.0));
        assert!(up2.integer_scale);

        // 3. Exact 3x integer upscale (720p remote on 4K local) -> full screen, pixel-exact nearest
        let up3 = compute_present_rect_for_viewport(
            3840,
            2160,
            0,
            1280,
            720,
            DisplayScaleMode::Fit,
            true,
            None,
            1.0,
            0.0,
            0.0,
        );
        assert_eq!((up3.x, up3.y, up3.w, up3.h), (0.0, 0.0, 3840.0, 2160.0));
        assert!(up3.integer_scale);

        // 4. Exact 2x integer downscale (4K remote on 1080p local) -> full screen with sharpening
        let dn2 = compute_present_rect_for_viewport(
            1920,
            1080,
            0,
            3840,
            2160,
            DisplayScaleMode::Fit,
            true,
            None,
            1.0,
            0.0,
            0.0,
        );
        assert_eq!((dn2.x, dn2.y, dn2.w, dn2.h), (0.0, 0.0, 1920.0, 1080.0));
        assert!(!dn2.integer_scale);
        assert!(dn2.sharpen > 0.0);

        // 5. Local 150% DPI scaling (2880x1620 @ 1.5x -> logical 1920x1080 vs remote 1920x1080) -> fills screen
        assert_eq!(
            fullscreen_should_fill_screen(2880, 1620, 1920, 1080, 1.5),
            (true, false)
        );
        let dpi_fill = compute_present_rect_for_viewport(
            2880,
            1620,
            0,
            1920,
            1080,
            DisplayScaleMode::Fit,
            true,
            None,
            1.5,
            0.0,
            0.0,
        );
        assert_eq!((dpi_fill.x, dpi_fill.y, dpi_fill.w, dpi_fill.h), (0.0, 0.0, 2880.0, 1620.0));
        assert!(!dpi_fill.integer_scale);

        // 6. Macroblock-aligned near-match (1360x768 remote on 1366x768 local) -> fills screen cleanly
        assert_eq!(
            fullscreen_should_fill_screen(1366, 768, 1360, 768, 1.0),
            (true, false)
        );
        let mb_fill = compute_present_rect_for_viewport(
            1366,
            768,
            0,
            1360,
            768,
            DisplayScaleMode::Fit,
            true,
            None,
            1.0,
            0.0,
            0.0,
        );
        assert_eq!((mb_fill.x, mb_fill.y, mb_fill.w, mb_fill.h), (0.0, 0.0, 1366.0, 768.0));

        // 7. Mismatched aspect ratio (16:9 remote on 16:10 or 21:9 local) MUST preserve aspect ratio
        //    even when windowed `scale_mode` was `Stretch`!
        assert_eq!(
            fullscreen_should_fill_screen(2560, 1600, 1920, 1080, 1.0),
            (false, false)
        );
        let ar1610 = compute_present_rect_for_viewport(
            2560,
            1600,
            0,
            1920,
            1080,
            DisplayScaleMode::Stretch,
            true,
            None,
            1.0,
            0.0,
            0.0,
        );
        assert_eq!((ar1610.x, ar1610.y, ar1610.w, ar1610.h), (0.0, 80.0, 2560.0, 1440.0));

        let ar219 = compute_present_rect_for_viewport(
            3440,
            1440,
            0,
            1920,
            1080,
            DisplayScaleMode::Stretch,
            true,
            None,
            1.0,
            0.0,
            0.0,
        );
        assert_eq!((ar219.x, ar219.y, ar219.w, ar219.h), (440.0, 0.0, 2560.0, 1440.0));

        // 8. Explicit user override while in fullscreen is still respected
        let manual_stretch = compute_present_rect_for_viewport(
            2560,
            1600,
            0,
            1920,
            1080,
            DisplayScaleMode::Stretch,
            true,
            Some(DisplayScaleMode::Stretch),
            1.0,
            0.0,
            0.0,
        );
        assert_eq!(
            (manual_stretch.x, manual_stretch.y, manual_stretch.w, manual_stretch.h),
            (0.0, 0.0, 2560.0, 1600.0)
        );
    }

    #[test]
    fn test_mac_cmd_ctrl_swap_defaults_false_for_1to1_win_key() {
        use super::{keycode_to_ps2_set1, parse_mac_swap_cmd_ctrl_env};
        use winit::keyboard::KeyCode;

        assert!(!parse_mac_swap_cmd_ctrl_env(None));
        assert!(!parse_mac_swap_cmd_ctrl_env(Some("")));
        assert!(!parse_mac_swap_cmd_ctrl_env(Some("0")));
        assert!(parse_mac_swap_cmd_ctrl_env(Some("1")));
        assert!(parse_mac_swap_cmd_ctrl_env(Some("true")));

        // Default (`false`): physical Win/Command sends Win (0x5B), Control sends Ctrl (0x1D).
        assert_eq!(keycode_to_ps2_set1(KeyCode::SuperLeft, false), Some((0x5B, true)));
        assert_eq!(keycode_to_ps2_set1(KeyCode::ControlLeft, false), Some((0x1D, false)));
        // Opt-in swap (`true`): Command <-> Control swap works when explicitly requested.
        assert_eq!(keycode_to_ps2_set1(KeyCode::SuperLeft, true), Some((0x1D, false)));
        assert_eq!(keycode_to_ps2_set1(KeyCode::ControlLeft, true), Some((0x5B, true)));
    }

    #[test]
    fn test_local_viewer_ctrl_alt_hotkey_never_leaks_task_switching_shortcuts() {
        use super::is_local_viewer_ctrl_alt_hotkey;

        // Task switching & system chords MUST stay `false` so WH_KEYBOARD_LL captures them for
        // the controlled Host instead of switching the controller's own windows.
        for shift in [false, true] {
            assert!(!is_local_viewer_ctrl_alt_hotkey(0x09 /* Tab */, shift));
            assert!(!is_local_viewer_ctrl_alt_hotkey(0x1B /* Esc */, shift));
            assert!(!is_local_viewer_ctrl_alt_hotkey(0x20 /* Space */, shift));
            assert!(!is_local_viewer_ctrl_alt_hotkey(0x73 /* F4 */, shift));
            assert!(!is_local_viewer_ctrl_alt_hotkey(0x2E /* Delete */, shift));
        }
        // Only AetherDesk's explicit local Viewer toolbar hotkeys pass through to `winit`.
        for vk in [0x53u32, 0x48, 0x52, 0x4D, 0x56, 0x41, 0x46, 0x31, 0x39] {
            assert!(is_local_viewer_ctrl_alt_hotkey(vk, false));
            assert!(!is_local_viewer_ctrl_alt_hotkey(vk, true));
        }
        assert!(is_local_viewer_ctrl_alt_hotkey(0x5A /* Z */, true));
        assert!(is_local_viewer_ctrl_alt_hotkey(0x51 /* Q */, true));
        assert!(!is_local_viewer_ctrl_alt_hotkey(0x5A /* Z */, false));
        assert!(!is_local_viewer_ctrl_alt_hotkey(0x51 /* Q */, false));
    }

    #[test]
    fn test_win32_ll_key_to_ps2_mapping_for_win_alt_tab_and_rshift() {
        use super::{vk_to_local_hotkey_keycode, win32_ll_key_to_ps2};
        use winit::keyboard::KeyCode;

        // Win keys always produce E0 0x5B / E0 0x5C regardless of raw scan_code/flags or unknown VK.
        assert_eq!(win32_ll_key_to_ps2(0x5B, 0x5B, 0x01, 0), Some((0x5B, true)));
        assert_eq!(win32_ll_key_to_ps2(0x5B, 0, 0, 0), Some((0x5B, true)));
        assert_eq!(win32_ll_key_to_ps2(0x5C, 0x5C, 0x01, 0), Some((0x5C, true)));
        assert_eq!(win32_ll_key_to_ps2(0xFF, 0x5B, 0, 0), Some((0x5B, true)));
        // Focus-gain LIFO #1 re-pin debounce guard: avoid double re-hooking within 500 ms.
        assert!(!super::should_repin_ll_hook_on_focus(1_350, 1_000));
        assert!(super::should_repin_ll_hook_on_focus(1_500, 1_000));
        assert!(super::should_repin_ll_hook_on_focus(500, 0));
        // Lock-free diagnostic packing round-trip.
        let packed = super::pack_ll_diag(0x5B, 0x0100, 0x01, true, 9);
        assert_eq!(super::unpack_ll_diag(packed), (0x5B, 0x0100, 0x01, true, 9));
        // Alt & Tab
        assert_eq!(win32_ll_key_to_ps2(0xA4, 0x38, 0, 0), Some((0x38, false)));
        assert_eq!(win32_ll_key_to_ps2(0xA5, 0x38, 0x01, 0), Some((0x38, true)));
        assert_eq!(win32_ll_key_to_ps2(0x09, 0x0F, 0, 0), Some((0x0F, false)));
        // Right Shift must NEVER carry extended=true even when VM/KVM drivers set LLKHF_EXTENDED.
        assert_eq!(win32_ll_key_to_ps2(0xA1, 0x36, 0x01, 0), Some((0x36, false)));
        assert_eq!(win32_ll_key_to_ps2(0xA0, 0x2A, 0, 0), Some((0x2A, false)));
        // Pause vs NumLock share scan 0x45; NumLock is extended, Pause is non-extended.
        assert_eq!(win32_ll_key_to_ps2(0x13, 0x45, 0, 0), Some((0x45, false)));
        assert_eq!(win32_ll_key_to_ps2(0x90, 0x45, 0x01, 0), Some((0x45, true)));
        // Local hotkey VK decoding
        assert_eq!(vk_to_local_hotkey_keycode(0x51), Some(KeyCode::KeyQ));
        assert_eq!(vk_to_local_hotkey_keycode(0x46), Some(KeyCode::KeyF));
        assert_eq!(vk_to_local_hotkey_keycode(0x31), Some(KeyCode::Digit1));
        assert_eq!(vk_to_local_hotkey_keycode(0x09), None);
    }
}

/// Parses `AETHER_MAC_SWAP_CMD_CTRL` (defaults to `false` so physical Win/Command maps 1:1 to
/// Windows `Win` `0x5B/0x5C` and `Control` maps 1:1 to `Ctrl` `0x1D`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_mac_swap_cmd_ctrl_env(raw: Option<&str>) -> bool {
    matches!(
        raw.unwrap_or_default().trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Returns `true` strictly for AetherDesk's own local Viewer `Ctrl+Alt+*` shortcuts handled by
/// `ViewportApp`. Every other `Alt+*` and `Ctrl+Alt+*` chord (notably `Alt+Tab`, `Alt+Shift+Tab`,
/// `Ctrl+Alt+Tab`, `Alt+Esc`, `Ctrl+Alt+Esc`, `Alt+Space`, `Alt+F4`) returns `false` so
/// `win_ll_hook` intercepts and forwards it exclusively to the controlled Host.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_local_viewer_ctrl_alt_hotkey(vk: u32, shift_down: bool) -> bool {
    if shift_down {
        matches!(vk, 0x5A /* Z */ | 0x51 /* Q */)
    } else {
        matches!(
            vk,
            0x53 /* S */
                | 0x48 /* H */
                | 0x52 /* R */
                | 0x4D /* M */
                | 0x56 /* V */
                | 0x41 /* A */
                | 0x46 /* F */
                | 0xDD /* ] */
                | 0x31..=0x39 /* 1..=9 */
        )
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn vk_to_local_hotkey_keycode(vk: u32) -> Option<KeyCode> {
    Some(match vk {
        0x53 => KeyCode::KeyS,
        0x48 => KeyCode::KeyH,
        0x52 => KeyCode::KeyR,
        0x4D => KeyCode::KeyM,
        0x56 => KeyCode::KeyV,
        0x41 => KeyCode::KeyA,
        0x46 => KeyCode::KeyF,
        0x5A => KeyCode::KeyZ,
        0x51 => KeyCode::KeyQ,
        0xDD => KeyCode::BracketRight,
        0x31 => KeyCode::Digit1,
        0x32 => KeyCode::Digit2,
        0x33 => KeyCode::Digit3,
        0x34 => KeyCode::Digit4,
        0x35 => KeyCode::Digit5,
        0x36 => KeyCode::Digit6,
        0x37 => KeyCode::Digit7,
        0x38 => KeyCode::Digit8,
        0x39 => KeyCode::Digit9,
        _ => return None,
    })
}

/// Deterministic Win32 `KBDLLHOOKSTRUCT -> PS/2 Set-1 (scan_code, extended)` translator modeled on
/// RustDesk `rdev` (`windows/common.rs`) so right-shift, pause/numlock, Win, Alt, Ctrl, and arrows
/// always produce exact IBM PC Set-1 scan codes without driver/VM flag quirks.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn win32_ll_key_to_ps2(
    vk: u32,
    raw_scan_code: u32,
    flags: u32,
    mapped_fallback_sc: u16,
) -> Option<(u16, bool)> {
    const LLKHF_EXTENDED_FLAG: u32 = 0x01;
    let is_ext_flag = (flags & LLKHF_EXTENDED_FLAG) != 0;
    let pair = match vk {
        0x5B /* VK_LWIN */ => (0x5B, true),
        0x5C /* VK_RWIN */ => (0x5C, true),
        0x5D /* VK_APPS */ => (0x5D, true),
        0x12 /* VK_MENU */ | 0xA4 /* VK_LMENU */ => (0x38, false),
        0xA5 /* VK_RMENU */ => (0x38, true),
        0x11 /* VK_CONTROL */ | 0xA2 /* VK_LCONTROL */ => (0x1D, false),
        0xA3 /* VK_RCONTROL */ => (0x1D, true),
        0x10 /* VK_SHIFT */ | 0xA0 /* VK_LSHIFT */ => (0x2A, false),
        // Match RustDesk `rdev`: Windows/VM drivers sometimes set LLKHF_EXTENDED on RShift (0x36),
        // which MUST stay non-extended so Host `SendInput` does not treat it as an extended key.
        0xA1 /* VK_RSHIFT */ => (0x36, false),
        0x09 /* VK_TAB */ => (0x0F, false),
        0x1B /* VK_ESCAPE */ => (0x01, false),
        0x13 /* VK_PAUSE */ => (0x45, false),
        0x90 /* VK_NUMLOCK */ => (0x45, true),
        0x2C /* VK_SNAPSHOT */ => (0x37, true),
        0x6F /* VK_DIVIDE */ => (0x35, true),
        0x0D /* VK_RETURN */ => (0x1C, is_ext_flag),
        _ => {
            let sc = (raw_scan_code & 0xFF) as u16;
            let sc = if sc != 0 { sc } else { mapped_fallback_sc & 0xFF };
            if sc == 0 {
                return None;
            }
            let force_ext = matches!(sc, 0x5B | 0x5C | 0x5D);
            (sc, is_ext_flag || force_ext)
        }
    };
    Some(pair)
}

/// Debounce gate for blur->focus LIFO #1 re-pinning so focus bounces never thrash
/// `SetWindowsHookExW` within 500 ms.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn should_repin_ll_hook_on_focus(now_ms: u64, last_rehook_ms: u64) -> bool {
    last_rehook_ms == 0 || now_ms.saturating_sub(last_rehook_ms) >= 500
}

/// Packs low-level keyboard hook telemetry into a single `u64` for lock-free 1-cycle recording
/// inside `ll_kbd_proc` (zero I/O, zero locks).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[inline]
fn pack_ll_diag(vk: u32, w_param: usize, flags: u32, fg: bool, branch: u8) -> u64 {
    (u64::from(vk & 0xFFFF))
        | (u64::from((w_param & 0xFFFF) as u16) << 16)
        | (u64::from((flags & 0xFF) as u8) << 32)
        | (u64::from(u8::from(fg)) << 40)
        | (u64::from(branch) << 48)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[inline]
fn unpack_ll_diag(packed: u64) -> (u16, u16, u8, bool, u8) {
    (
        (packed & 0xFFFF) as u16,
        ((packed >> 16) & 0xFFFF) as u16,
        ((packed >> 32) & 0xFF) as u8,
        ((packed >> 40) & 0xFF) != 0,
        ((packed >> 48) & 0xFF) as u8,
    )
}

/// Persistent Windows `WH_KEYBOARD_LL` keyboard grab modeled directly on SDL2/Moonlight
/// (`SDL_windowswindow.c` + `SDL_windowsevents.c`) and CrossDesk (`keyboard_capturer.cpp`),
/// with automatic live self-probe and dedicated-thread fallback (FreeRDP / TigerVNC / RustDesk).
///
/// Key guarantees:
/// 1. Installed directly on the `winit` UI thread AFTER `GpuVideoState::new` completes (so the
///    500 ms DX12 shader compilation never stalls or times out the hook; zero background-thread
///    `PostThreadMessageW` races or `TIME_CRITICAL` thread quirks).
/// 2. Immediately verified via an ephemeral off-thread one-shot silent `VK_NONAME` (`0xE8`) probe
///    (`AETHER_HOOK_PROBE_EXTRA_INFO`, swallowed in `ll_kbd_proc`). If the UI-thread hook ever
///    fails live delivery, automatically unhooks on the UI thread and falls back to a clean
///    dedicated `GetMessageW` hook thread (`hmod = 0` primary, `GetModuleHandleW(NULL)` fallback).
/// 3. ZERO disk I/O, ZERO `tracing::info!`, ZERO `SendInput`, and ZERO blocking locks inside
///    `ll_kbd_proc` — only lock-free atomics (~5 ns/event) so Windows' `300 ms`
///    `LowLevelHooksTimeout` can never silently evict our hook.
/// 4. NEVER unhooks on blur and NEVER re-pins during startup; only re-pins once after an actual
///    blur->focus cycle (>= 500 ms debounce) or after a leaked key's KeyUp.
#[cfg(target_os = "windows")]
mod win_ll_hook {
    use aether_proto::{
        InputEvent, AETHER_HOOK_PROBE_EXTRA_INFO, AETHER_INJECTED_EXTRA_INFO,
        AETHER_LOCAL_MASK_EXTRA_INFO,
    };
    use std::sync::{
        atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, AtomicU8, Ordering},
        OnceLock, RwLock,
    };
    use tokio::sync::mpsc::UnboundedSender;
    use winit::window::Window;

    const WH_KEYBOARD_LL: i32 = 13;
    const HC_ACTION: i32 = 0;
    const WM_QUIT: u32 = 0x0012;
    const WM_USER: u32 = 0x0400;
    const WM_APP: u32 = 0x8000;
    const WM_REFRESH_LL_HOOK: u32 = WM_APP + 1;
    const PM_NOREMOVE: u32 = 0x0000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const MODE_NONE: u8 = 0;
    const MODE_UI_THREAD: u8 = 1;
    const MODE_DEDICATED_THREAD: u8 = 2;
    const WM_KEYDOWN: usize = 0x0100;
    const WM_KEYUP: usize = 0x0101;
    const WM_SYSKEYDOWN: usize = 0x0104;
    const WM_SYSKEYUP: usize = 0x0105;
    const VK_TAB: u32 = 0x09;
    const VK_SHIFT: i32 = 0x10;
    const VK_SHIFT_U32: u32 = 0x10;
    const VK_CONTROL: i32 = 0x11;
    const VK_CONTROL_U32: u32 = 0x11;
    const VK_MENU: u32 = 0x12;
    const VK_CAPITAL: u32 = 0x14;
    const VK_ESCAPE: u32 = 0x1B;
    const VK_LWIN: u32 = 0x5B;
    const VK_RWIN: u32 = 0x5C;
    const VK_NUMLOCK: u32 = 0x90;
    const VK_SCROLL: u32 = 0x91;
    const VK_LSHIFT: i32 = 0xA0;
    const VK_RSHIFT: i32 = 0xA1;
    const VK_LSHIFT_U32: u32 = 0xA0;
    const VK_RSHIFT_U32: u32 = 0xA1;
    const VK_LCONTROL: i32 = 0xA2;
    const VK_RCONTROL: i32 = 0xA3;
    const VK_LCONTROL_U32: u32 = 0xA2;
    const VK_RCONTROL_U32: u32 = 0xA3;
    const VK_LMENU: u32 = 0xA4;
    const VK_RMENU: u32 = 0xA5;
    const VK_PACKET: u32 = 0xE7;
    const VK_NONAME: u16 = 0xE8;
    const INPUT_KEYBOARD: u32 = 1;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const LLKHF_INJECTED: u32 = 0x10;
    const LLKHF_ALTDOWN: u32 = 0x20;
    const HID_USAGE_PAGE_GENERIC: u16 = 0x01;
    const HID_USAGE_GENERIC_KEYBOARD: u16 = 0x06;
    const RIDEV_REMOVE: u32 = 0x0000_0001;

    #[repr(C)]
    struct RawInputDevice {
        us_usage_page: u16,
        us_usage: u16,
        dw_flags: u32,
        hwnd_target: isize,
    }

    #[cfg(target_pointer_width = "64")]
    const _: [(); 16] = [(); std::mem::size_of::<RawInputDevice>()];

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    struct KbdLlHookStruct {
        vk_code: u32,
        scan_code: u32,
        flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeybdInput {
        w_vk: u16,
        w_scan: u16,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct MouseInputPad {
        dx: i32,
        dy: i32,
        mouse_data: u32,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    union RawInputUnion {
        ki: KeybdInput,
        #[allow(dead_code)]
        _mi: MouseInputPad,
    }

    #[repr(C)]
    struct RawInput {
        r#type: u32,
        u: RawInputUnion,
    }

    #[repr(C)]
    #[derive(Default)]
    struct Msg {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn SetWindowsHookExW(
            id_hook: i32,
            lpfn: unsafe extern "system" fn(i32, usize, isize) -> isize,
            hmod: isize,
            dw_thread_id: u32,
        ) -> isize;
        fn UnhookWindowsHookEx(hhk: isize) -> i32;
        fn CallNextHookEx(hhk: isize, n_code: i32, w_param: usize, l_param: isize) -> isize;
        fn GetForegroundWindow() -> isize;
        fn GetWindowThreadProcessId(hwnd: isize, lpdw_process_id: *mut u32) -> u32;
        fn GetAsyncKeyState(vkey: i32) -> i16;
        fn MapVirtualKeyW(u_code: u32, u_map_type: u32) -> u32;
        fn SendInput(c_inputs: u32, p_inputs: *const RawInput, cb_size: i32) -> u32;
        fn GetMessageW(lp_msg: *mut Msg, hwnd: isize, min: u32, max: u32) -> i32;
        fn PeekMessageW(
            lp_msg: *mut Msg,
            hwnd: isize,
            min: u32,
            max: u32,
            remove_msg: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn PostThreadMessageW(id_thread: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn RegisterRawInputDevices(
            p_raw_input_devices: *const RawInputDevice,
            ui_num_devices: u32,
            cb_size: u32,
        ) -> i32;
        fn GetRegisteredRawInputDevices(
            p_raw_input_devices: *mut RawInputDevice,
            pui_num_devices: *mut u32,
            cb_size: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn GetCurrentProcessId() -> u32;
        fn GetCurrentThreadId() -> u32;
        fn CloseHandle(h_object: isize) -> i32;
        fn GetLastError() -> u32;
        fn GetTickCount64() -> u64;
        fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: isize,
            desired_access: u32,
            token_handle: *mut isize,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: isize,
            token_information_class: u32,
            token_information: *mut std::ffi::c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    static TARGET_PID: AtomicU32 = AtomicU32::new(0);
    static TARGET_HWND: AtomicIsize = AtomicIsize::new(0);
    static HOOK_MODE: AtomicU8 = AtomicU8::new(MODE_NONE);
    static HOOK_GENERATION: AtomicU32 = AtomicU32::new(0);
    static UI_HOOK_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static UI_HOOK_TID: AtomicU32 = AtomicU32::new(0);
    static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);
    static HOOK_THREAD_SPAWNED: AtomicBool = AtomicBool::new(false);
    static HOOK_HANDLE_VAL: AtomicIsize = AtomicIsize::new(0);
    static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
    static WINIT_FOCUSED: AtomicBool = AtomicBool::new(true);
    static WAS_BLURRED: AtomicBool = AtomicBool::new(false);
    static MODAL_OPEN: AtomicBool = AtomicBool::new(false);
    static CAPTURE_ENABLED: AtomicBool = AtomicBool::new(true);
    static LWIN_HELD: AtomicBool = AtomicBool::new(false);
    static RWIN_HELD: AtomicBool = AtomicBool::new(false);
    static LALT_HELD: AtomicBool = AtomicBool::new(false);
    static RALT_HELD: AtomicBool = AtomicBool::new(false);
    static LCTRL_HELD: AtomicBool = AtomicBool::new(false);
    static RCTRL_HELD: AtomicBool = AtomicBool::new(false);
    static LSHIFT_HELD: AtomicBool = AtomicBool::new(false);
    static RSHIFT_HELD: AtomicBool = AtomicBool::new(false);
    /// Physical modifier state on the user's keyboard (kept intact across local hotkeys such as
    /// holding `Ctrl+Alt` while tapping `]` repeatedly to cycle devices, even after remote Host
    /// modifiers have been cleanly released via `release_all_hook_keys()`).
    static PHYS_LALT_HELD: AtomicBool = AtomicBool::new(false);
    static PHYS_RALT_HELD: AtomicBool = AtomicBool::new(false);
    static PHYS_LCTRL_HELD: AtomicBool = AtomicBool::new(false);
    static PHYS_RCTRL_HELD: AtomicBool = AtomicBool::new(false);
    static PHYS_LSHIFT_HELD: AtomicBool = AtomicBool::new(false);
    static PHYS_RSHIFT_HELD: AtomicBool = AtomicBool::new(false);
    /// Tracks non-modifier VKs consumed by local `Ctrl+Alt+*` hotkeys so their matching `KeyUp`
    /// is cleanly swallowed without leaking to either the remote Host or local Windows.
    static SWALLOWED_LOCAL_VKS: [AtomicU64; 4] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    static WINIT_LEAK_LOG_COUNT: AtomicU32 = AtomicU32::new(0);
    static LAST_REHOOK_MS: AtomicU64 = AtomicU64::new(0);
    static REPIN_COUNT: AtomicU32 = AtomicU32::new(0);
    static LL_PROBE_SEEN: AtomicBool = AtomicBool::new(false);
    static LL_CALL_COUNT: AtomicU64 = AtomicU64::new(0);
    static LL_SWALLOW_COUNT: AtomicU64 = AtomicU64::new(0);
    static LL_LAST_DIAG: AtomicU64 = AtomicU64::new(0);

    unsafe fn is_process_elevated_win32() -> bool {
        let mut tok: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 || tok == 0 {
            return false;
        }
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            tok,
            TOKEN_ELEVATION_CLASS,
            (&mut elev as *mut TokenElevation).cast::<std::ffi::c_void>(),
            std::mem::size_of::<TokenElevation>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(tok);
        ok != 0 && elev.token_is_elevated != 0
    }

    unsafe fn unregister_keyboard_raw_input() -> (bool, u32) {
        let rid = RawInputDevice {
            us_usage_page: HID_USAGE_PAGE_GENERIC,
            us_usage: HID_USAGE_GENERIC_KEYBOARD,
            dw_flags: RIDEV_REMOVE,
            hwnd_target: 0,
        };
        let sz = std::mem::size_of::<RawInputDevice>() as u32;
        let ok = RegisterRawInputDevices(&rid, 1, sz) != 0;
        let mut remaining: u32 = 0;
        let _ = GetRegisteredRawInputDevices(std::ptr::null_mut(), &mut remaining, sz);
        (ok, remaining)
    }

    unsafe fn install_ll_hook_handle(prefer_module_handle: bool) -> (isize, isize, u32) {
        let exe_hmod = GetModuleHandleW(std::ptr::null());
        let first_hmod = if prefer_module_handle { exe_hmod } else { 0 };
        let second_hmod = if prefer_module_handle { 0 } else { exe_hmod };
        let mut used_hmod = first_hmod;
        let mut hook = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kbd_proc, first_hmod, 0);
        let mut err = if hook == 0 { GetLastError() } else { 0 };
        if hook == 0 && second_hmod != first_hmod {
            used_hmod = second_hmod;
            hook = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kbd_proc, second_hmod, 0);
            err = if hook == 0 { GetLastError() } else { 0 };
        }
        (hook, used_hmod, err)
    }

    #[inline]
    fn record_ll_diag(vk: u32, w_param: usize, flags: u32, fg: bool, branch: u8) {
        LL_LAST_DIAG.store(
            super::pack_ll_diag(vk, w_param, flags, fg, branch),
            Ordering::Relaxed,
        );
    }

    #[inline]
    fn send_viewport_event(ev: super::ViewportEvent) {
        if let Some(cell) = VIEWPORT_PROXY.get() {
            if let Ok(guard) = cell.try_read() {
                if let Some(proxy) = guard.as_ref() {
                    let _ = proxy.send_event(ev);
                }
            }
        }
    }

    unsafe fn send_vk_noname_with_extra(extra_info: usize) {
        let down = RawInput {
            r#type: INPUT_KEYBOARD,
            u: RawInputUnion {
                ki: KeybdInput {
                    w_vk: VK_NONAME,
                    w_scan: 0,
                    dw_flags: 0,
                    time: 0,
                    dw_extra_info: extra_info,
                },
            },
        };
        let up = RawInput {
            r#type: INPUT_KEYBOARD,
            u: RawInputUnion {
                ki: KeybdInput {
                    w_vk: VK_NONAME,
                    w_scan: 0,
                    dw_flags: KEYEVENTF_KEYUP,
                    time: 0,
                    dw_extra_info: extra_info,
                },
            },
        };
        let inputs = [down, up];
        let _ = SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<RawInput>() as i32,
        );
    }

    fn spawn_live_hook_probe(generation: u32, is_ui_mode: bool) {
        let _ = std::thread::Builder::new()
            .name("viewer-kbd-probe".into())
            .spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(140));
                if HOOK_GENERATION.load(Ordering::Acquire) != generation
                    || !HOOK_ACTIVE.load(Ordering::Acquire)
                {
                    return;
                }
                unsafe {
                    send_vk_noname_with_extra(AETHER_HOOK_PROBE_EXTRA_INFO);
                }
                std::thread::sleep(std::time::Duration::from_millis(120));
                if HOOK_GENERATION.load(Ordering::Acquire) != generation
                    || !HOOK_ACTIVE.load(Ordering::Acquire)
                {
                    return;
                }
                let seen = LL_PROBE_SEEN.load(Ordering::Acquire);
                let calls = LL_CALL_COUNT.load(Ordering::Relaxed);
                let swallows = LL_SWALLOW_COUNT.load(Ordering::Relaxed);
                let hhook = HOOK_HANDLE_VAL.load(Ordering::Acquire);
                let mode_str = if is_ui_mode {
                    "ui_thread"
                } else {
                    "dedicated_thread"
                };
                if seen {
                    tracing::info!(
                        "WH_KEYBOARD_LL live self-probe PASSED (mode={mode_str}, hhook=0x{hhook:X}, ll_calls={calls}, ll_swallows={swallows})"
                    );
                } else if is_ui_mode {
                    let elevated = unsafe { is_process_elevated_win32() };
                    let fg_hwnd = unsafe { GetForegroundWindow() };
                    let target_hwnd = TARGET_HWND.load(Ordering::Acquire);
                    tracing::warn!(
                        "WH_KEYBOARD_LL live self-probe FAILED on UI thread (hhook=0x{hhook:X}, ll_calls={calls}, elevated={elevated}, fg_hwnd=0x{fg_hwnd:X}, target_hwnd=0x{target_hwnd:X}); falling back to dedicated hook thread"
                    );
                    send_viewport_event(super::ViewportEvent::FallbackToDedicatedHookThread);
                } else {
                    let elevated = unsafe { is_process_elevated_win32() };
                    let fg_hwnd = unsafe { GetForegroundWindow() };
                    let target_hwnd = TARGET_HWND.load(Ordering::Acquire);
                    tracing::warn!(
                        "WH_KEYBOARD_LL live self-probe FAILED on BOTH UI thread and dedicated thread (hhook=0x{hhook:X}, ll_calls={calls}, elevated={elevated}, fg_hwnd=0x{fg_hwnd:X}, target_hwnd=0x{target_hwnd:X})"
                    );
                }
            });
    }
    static HOOK_HELD_SCANCODES: [AtomicU64; 8] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    /// Keys already held down BEFORE the Viewer window gained focus (SDL2 `pre_hook_key_state`
    /// pattern), so releasing them inside the Viewer passes through locally without sticking.
    static PRE_GRAB_VKS: [AtomicU64; 4] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    static INPUT_TX: OnceLock<RwLock<Option<UnboundedSender<InputEvent>>>> = OnceLock::new();
    static VIEWPORT_PROXY: OnceLock<RwLock<Option<super::ViewportProxy>>> = OnceLock::new();

    #[inline]
    fn scancode_slot(scan_code: u16, extended: bool) -> (usize, u64) {
        let idx = (usize::from(extended) << 8) | (usize::from(scan_code) & 0xFF);
        (idx >> 6, 1u64 << (idx & 63))
    }

    #[inline]
    fn mark_scancode_held(scan_code: u16, extended: bool) {
        let (word, bit) = scancode_slot(scan_code, extended);
        HOOK_HELD_SCANCODES[word].fetch_or(bit, Ordering::AcqRel);
    }

    #[inline]
    fn clear_scancode_held(scan_code: u16, extended: bool) {
        let (word, bit) = scancode_slot(scan_code, extended);
        HOOK_HELD_SCANCODES[word].fetch_and(!bit, Ordering::AcqRel);
    }

    #[inline]
    pub fn is_scancode_latched(scan_code: u16, extended: bool) -> bool {
        let (word, bit) = scancode_slot(scan_code, extended);
        (HOOK_HELD_SCANCODES[word].load(Ordering::Acquire) & bit) != 0
    }

    #[inline]
    fn clear_pre_grab_vk(vk: u32) -> bool {
        if vk >= 256 {
            return false;
        }
        let word = (vk >> 6) as usize;
        let bit = 1u64 << (vk & 63);
        (PRE_GRAB_VKS[word].fetch_and(!bit, Ordering::AcqRel) & bit) != 0
    }

    unsafe fn snapshot_pre_grab_keys() {
        for slot in &PRE_GRAB_VKS {
            slot.store(0, Ordering::Release);
        }
        const TRACKED_VKS: &[u32] = &[
            VK_LWIN,
            VK_RWIN,
            VK_LMENU,
            VK_RMENU,
            VK_MENU,
            VK_LCONTROL_U32,
            VK_RCONTROL_U32,
            VK_CONTROL_U32,
            VK_LSHIFT_U32,
            VK_RSHIFT_U32,
            VK_SHIFT_U32,
            VK_TAB,
            VK_ESCAPE,
        ];
        for &vk in TRACKED_VKS {
            if ((GetAsyncKeyState(vk as i32) as u16) & 0x8000) != 0 {
                let word = (vk >> 6) as usize;
                let bit = 1u64 << (vk & 63);
                PRE_GRAB_VKS[word].fetch_or(bit, Ordering::AcqRel);
            }
        }
    }

    #[inline]
    fn any_hook_key_held() -> bool {
        if LWIN_HELD.load(Ordering::Relaxed)
            || RWIN_HELD.load(Ordering::Relaxed)
            || LALT_HELD.load(Ordering::Relaxed)
            || RALT_HELD.load(Ordering::Relaxed)
            || LCTRL_HELD.load(Ordering::Relaxed)
            || RCTRL_HELD.load(Ordering::Relaxed)
            || LSHIFT_HELD.load(Ordering::Relaxed)
            || RSHIFT_HELD.load(Ordering::Relaxed)
        {
            return true;
        }
        HOOK_HELD_SCANCODES
            .iter()
            .any(|w| w.load(Ordering::Acquire) != 0)
    }

    #[inline]
    fn send_key(scan_code: u16, extended: bool, pressed: bool) {
        if let Some(cell) = INPUT_TX.get() {
            if let Ok(guard) = cell.try_read() {
                if let Some(tx) = guard.as_ref() {
                    let _ = tx.send(InputEvent::KeyScanCode {
                        scan_code,
                        extended,
                        pressed,
                    });
                }
            }
        }
    }

    #[inline]
    fn send_local_hotkey_event(vk: u32, shift: bool) {
        send_viewport_event(super::ViewportEvent::LocalHotkey { vk, shift });
    }

    /// Injects a silent unassigned mask key (`VK_NONAME` / `0xE8`) on focus-boundary `Win` releases
    /// so Windows Explorer never treats a stray `VK_LWIN` release as a lone Start Menu tap.
    unsafe fn send_local_mask_key() {
        send_vk_noname_with_extra(AETHER_LOCAL_MASK_EXTRA_INFO);
    }

    fn release_all_hook_keys() {
        // Clear modifier bits first so non-modifier keys release BEFORE their modifiers
        // (preventing the remote OS from seeing a bare chord key after releasing Win/Alt/Ctrl).
        for &(sc, ext) in &[
            (0x5Bu16, true),
            (0x5C, true),
            (0x38, false),
            (0x38, true),
            (0x1D, false),
            (0x1D, true),
            (0x2A, false),
            (0x36, false),
        ] {
            clear_scancode_held(sc, ext);
        }

        for (word_idx, word_atomic) in HOOK_HELD_SCANCODES.iter().enumerate() {
            let mut bits = word_atomic.swap(0, Ordering::AcqRel);
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let idx = (word_idx << 6) | tz;
                let extended = (idx & 0x100) != 0;
                let scan_code = (idx & 0xFF) as u16;
                send_key(scan_code, extended, false);
            }
        }
        if LWIN_HELD.swap(false, Ordering::Relaxed) {
            send_key(0x5B, true, false);
        }
        if RWIN_HELD.swap(false, Ordering::Relaxed) {
            send_key(0x5C, true, false);
        }
        if LALT_HELD.swap(false, Ordering::Relaxed) {
            send_key(0x38, false, false);
        }
        if RALT_HELD.swap(false, Ordering::Relaxed) {
            send_key(0x38, true, false);
        }
        if LCTRL_HELD.swap(false, Ordering::Relaxed) {
            send_key(0x1D, false, false);
        }
        if RCTRL_HELD.swap(false, Ordering::Relaxed) {
            send_key(0x1D, true, false);
        }
        if LSHIFT_HELD.swap(false, Ordering::Relaxed) {
            send_key(0x2A, false, false);
        }
        if RSHIFT_HELD.swap(false, Ordering::Relaxed) {
            send_key(0x36, false, false);
        }
    }

    #[inline]
    unsafe fn is_viewer_foreground() -> bool {
        if !CAPTURE_ENABLED.load(Ordering::Relaxed) || MODAL_OPEN.load(Ordering::Relaxed) {
            return false;
        }
        let fg = GetForegroundWindow();
        if fg == 0 {
            return WINIT_FOCUSED.load(Ordering::Acquire);
        }
        let target_hwnd = TARGET_HWND.load(Ordering::Acquire);
        if target_hwnd != 0 {
            // Strictly match the primary remote-desktop viewport HWND so independent sibling
            // windows (such as Remote Terminal windows in the same process!) NEVER get their
            // keyboard shortcuts or IME intercepted by `WH_KEYBOARD_LL`.
            return fg == target_hwnd;
        }
        let my_pid = TARGET_PID.load(Ordering::Acquire);
        if my_pid == 0 {
            return false;
        }
        let mut fg_pid: u32 = 0;
        GetWindowThreadProcessId(fg, &mut fg_pid);
        fg_pid == my_pid
    }

    #[inline]
    fn mark_swallowed_local_vk(vk: u32) -> bool {
        if vk >= 256 {
            return false;
        }
        let word = (vk >> 6) as usize;
        let bit = 1u64 << (vk & 63);
        (SWALLOWED_LOCAL_VKS[word].fetch_or(bit, Ordering::AcqRel) & bit) != 0
    }

    #[inline]
    fn clear_swallowed_local_vk(vk: u32) -> bool {
        if vk >= 256 {
            return false;
        }
        let word = (vk >> 6) as usize;
        let bit = 1u64 << (vk & 63);
        (SWALLOWED_LOCAL_VKS[word].fetch_and(!bit, Ordering::AcqRel) & bit) != 0
    }

    fn clear_all_phys_modifiers() {
        PHYS_LALT_HELD.store(false, Ordering::Relaxed);
        PHYS_RALT_HELD.store(false, Ordering::Relaxed);
        PHYS_LCTRL_HELD.store(false, Ordering::Relaxed);
        PHYS_RCTRL_HELD.store(false, Ordering::Relaxed);
        PHYS_LSHIFT_HELD.store(false, Ordering::Relaxed);
        PHYS_RSHIFT_HELD.store(false, Ordering::Relaxed);
        for slot in &SWALLOWED_LOCAL_VKS {
            slot.store(0, Ordering::Release);
        }
    }

    fn phys_modifier_flag_for_vk(vk: u32) -> Option<&'static AtomicBool> {
        match vk {
            VK_LMENU | VK_MENU => Some(&PHYS_LALT_HELD),
            VK_RMENU => Some(&PHYS_RALT_HELD),
            VK_LCONTROL_U32 | VK_CONTROL_U32 => Some(&PHYS_LCTRL_HELD),
            VK_RCONTROL_U32 => Some(&PHYS_RCTRL_HELD),
            VK_LSHIFT_U32 | VK_SHIFT_U32 => Some(&PHYS_LSHIFT_HELD),
            VK_RSHIFT_U32 => Some(&PHYS_RSHIFT_HELD),
            _ => None,
        }
    }

    #[inline]
    unsafe fn is_ctrl_down() -> bool {
        LCTRL_HELD.load(Ordering::Relaxed)
            || RCTRL_HELD.load(Ordering::Relaxed)
            || PHYS_LCTRL_HELD.load(Ordering::Relaxed)
            || PHYS_RCTRL_HELD.load(Ordering::Relaxed)
            || ((GetAsyncKeyState(VK_CONTROL) as u16) & 0x8000) != 0
            || ((GetAsyncKeyState(VK_LCONTROL) as u16) & 0x8000) != 0
            || ((GetAsyncKeyState(VK_RCONTROL) as u16) & 0x8000) != 0
    }

    #[inline]
    unsafe fn is_alt_down(kb_flags: u32) -> bool {
        LALT_HELD.load(Ordering::Relaxed)
            || RALT_HELD.load(Ordering::Relaxed)
            || PHYS_LALT_HELD.load(Ordering::Relaxed)
            || PHYS_RALT_HELD.load(Ordering::Relaxed)
            || (kb_flags & LLKHF_ALTDOWN) != 0
            || ((GetAsyncKeyState(VK_MENU as i32) as u16) & 0x8000) != 0
            || ((GetAsyncKeyState(VK_LMENU as i32) as u16) & 0x8000) != 0
            || ((GetAsyncKeyState(VK_RMENU as i32) as u16) & 0x8000) != 0
    }

    #[inline]
    unsafe fn is_shift_down() -> bool {
        LSHIFT_HELD.load(Ordering::Relaxed)
            || RSHIFT_HELD.load(Ordering::Relaxed)
            || PHYS_LSHIFT_HELD.load(Ordering::Relaxed)
            || PHYS_RSHIFT_HELD.load(Ordering::Relaxed)
            || ((GetAsyncKeyState(VK_SHIFT) as u16) & 0x8000) != 0
            || ((GetAsyncKeyState(VK_LSHIFT) as u16) & 0x8000) != 0
            || ((GetAsyncKeyState(VK_RSHIFT) as u16) & 0x8000) != 0
    }

    fn modifier_flag_for_vk(vk: u32) -> Option<&'static AtomicBool> {
        match vk {
            VK_LWIN => Some(&LWIN_HELD),
            VK_RWIN => Some(&RWIN_HELD),
            VK_LMENU | VK_MENU => Some(&LALT_HELD),
            VK_RMENU => Some(&RALT_HELD),
            VK_LCONTROL_U32 | VK_CONTROL_U32 => Some(&LCTRL_HELD),
            VK_RCONTROL_U32 => Some(&RCTRL_HELD),
            VK_LSHIFT_U32 | VK_SHIFT_U32 => Some(&LSHIFT_HELD),
            VK_RSHIFT_U32 => Some(&RSHIFT_HELD),
            _ => None,
        }
    }

    unsafe extern "system" fn ll_kbd_proc(code: i32, w_param: usize, l_param: isize) -> isize {
        LL_CALL_COUNT.fetch_add(1, Ordering::Relaxed);
        if code != HC_ACTION || l_param == 0 {
            record_ll_diag(0, w_param, 0, false, 12);
            return CallNextHookEx(0, code, w_param, l_param);
        }
        let kb = &*(l_param as *const KbdLlHookStruct);
        // Live one-shot startup self-probe: confirm delivery & swallow silently so `winit` never sees it.
        if (kb.flags & LLKHF_INJECTED) != 0 && kb.dw_extra_info == AETHER_HOOK_PROBE_EXTRA_INFO {
            LL_PROBE_SEEN.store(true, Ordering::Release);
            LL_SWALLOW_COUNT.fetch_add(1, Ordering::Relaxed);
            record_ll_diag(kb.vk_code, w_param, kb.flags, true, 1);
            return 1;
        }
        // Skip ONLY our own injected events (Host loopback self-test & local mask key).
        let is_self_injected = (kb.flags & LLKHF_INJECTED) != 0
            && (kb.dw_extra_info == AETHER_INJECTED_EXTRA_INFO
                || kb.dw_extra_info == AETHER_LOCAL_MASK_EXTRA_INFO);
        if is_self_injected || kb.vk_code == VK_PACKET {
            record_ll_diag(kb.vk_code, w_param, kb.flags, false, 2);
            return CallNextHookEx(0, code, w_param, l_param);
        }

        let pressed = matches!(w_param, WM_KEYDOWN | WM_SYSKEYDOWN);
        let released = matches!(w_param, WM_KEYUP | WM_SYSKEYUP);
        if !pressed && !released {
            record_ll_diag(kb.vk_code, w_param, kb.flags, false, 3);
            return CallNextHookEx(0, code, w_param, l_param);
        }

        let any_latched = any_hook_key_held();
        let fg = is_viewer_foreground();
        if !fg && !any_latched {
            record_ll_diag(kb.vk_code, w_param, kb.flags, fg, 4);
            return CallNextHookEx(0, code, w_param, l_param);
        }

        let vk = kb.vk_code;
        // International keyboard layouts synthesize a fake `VK_LCONTROL` (`0x21D`) ahead of `AltGr`;
        // drop it while focused so it never spoofs `ctrl_down`.
        if fg && vk == VK_LCONTROL_U32 && (kb.scan_code & 0xFFF) == 0x21D {
            LL_SWALLOW_COUNT.fetch_add(1, Ordering::Relaxed);
            record_ll_diag(vk, w_param, kb.flags, fg, 9);
            return 1;
        }

        let mapped_fallback = if (kb.scan_code & 0xFF) == 0 {
            (MapVirtualKeyW(vk, 0) & 0xFF) as u16
        } else {
            0
        };
        let Some((scan_code, extended)) =
            super::win32_ll_key_to_ps2(vk, kb.scan_code, kb.flags, mapped_fallback)
        else {
            record_ll_diag(vk, w_param, kb.flags, fg, 5);
            return CallNextHookEx(0, code, w_param, l_param);
        };

        let mod_flag = modifier_flag_for_vk(vk);
        let was_latched = is_scancode_latched(scan_code, extended)
            || mod_flag.is_some_and(|f| f.load(Ordering::Relaxed));

        // Viewer lost focus while keys were still held: release cleanly on Host and pass locally.
        if !fg {
            clear_all_phys_modifiers();
            if released && was_latched {
                clear_scancode_held(scan_code, extended);
                if let Some(f) = mod_flag {
                    f.store(false, Ordering::Relaxed);
                }
                send_key(scan_code, extended, false);
            } else if any_latched {
                release_all_hook_keys();
            }
            record_ll_diag(vk, w_param, kb.flags, fg, 6);
            return CallNextHookEx(0, code, w_param, l_param);
        }

        let is_lock_key = matches!(vk, VK_CAPITAL | VK_NUMLOCK | VK_SCROLL);
        if is_lock_key {
            // Forward lock keys to Host AND pass through locally so keyboard LEDs remain accurate
            // (exact RustDesk `keyboard.rs` behavior).
            if pressed {
                mark_scancode_held(scan_code, extended);
            } else {
                clear_scancode_held(scan_code, extended);
            }
            send_key(scan_code, extended, pressed);
            record_ll_diag(vk, w_param, kb.flags, fg, 7);
            return CallNextHookEx(0, code, w_param, l_param);
        }

        let win_held = LWIN_HELD.load(Ordering::Relaxed) || RWIN_HELD.load(Ordering::Relaxed);
        let alt_held = is_alt_down(kb.flags);
        let ctrl_down = is_ctrl_down();
        let shift_down = is_shift_down();

        // Explicit local Viewer toolbar hotkeys (`Ctrl+Alt+S/H/R/M/V/A/F/]/1..9` & `Shift+Z/Q`):
        // release held remote modifiers while keeping `PHYS_*_HELD` intact so the user can hold
        // `Ctrl+Alt` and tap `]` repeatedly to cycle connected devices without lifting all 3 keys!
        // `Alt+Tab`, `Alt+Shift+Tab`, `Ctrl+Alt+Tab`, `Alt+Esc`, `Alt+Space`, `Alt+F4`, `Win`,
        // `Win+*`, and `Ctrl+Esc` are NEVER matched here — they go 100% exclusively to Host!
        if pressed
            && !win_held
            && ctrl_down
            && alt_held
            && mod_flag.is_none()
            && super::is_local_viewer_ctrl_alt_hotkey(vk, shift_down)
        {
            if !mark_swallowed_local_vk(vk) {
                release_all_hook_keys();
                send_local_hotkey_event(vk, shift_down);
            }
            LL_SWALLOW_COUNT.fetch_add(1, Ordering::Relaxed);
            record_ll_diag(vk, w_param, kb.flags, fg, 8);
            return 1;
        }

        let is_win = matches!(vk, VK_LWIN | VK_RWIN);
        let phys_mod_flag = phys_modifier_flag_for_vk(vk);

        if pressed {
            let _ = clear_pre_grab_vk(vk);
            let _ = clear_swallowed_local_vk(vk);
            if let Some(f) = mod_flag {
                // Swallow OS key-repeat of modifiers still physically held across a local hotkey
                // (e.g. holding `Ctrl+Alt` while tapping `]`) so they never re-press on the new Host!
                let already_phys = phys_mod_flag.is_some_and(|pf| pf.swap(true, Ordering::Relaxed));
                if already_phys || f.swap(true, Ordering::Relaxed) {
                    LL_SWALLOW_COUNT.fetch_add(1, Ordering::Relaxed);
                    record_ll_diag(vk, w_param, kb.flags, fg, 9);
                    return 1;
                }
                mark_scancode_held(scan_code, extended);
            } else {
                mark_scancode_held(scan_code, extended);
            }
            send_key(scan_code, extended, true);
            LL_SWALLOW_COUNT.fetch_add(1, Ordering::Relaxed);
            record_ll_diag(vk, w_param, kb.flags, fg, 9);
            return 1;
        }

        // Released while Viewer is focused:
        let was_phys_mod = phys_mod_flag.is_some_and(|pf| pf.swap(false, Ordering::Relaxed));
        if clear_swallowed_local_vk(vk) {
            LL_SWALLOW_COUNT.fetch_add(1, Ordering::Relaxed);
            record_ll_diag(vk, w_param, kb.flags, fg, 10);
            return 1;
        }
        if was_latched {
            clear_scancode_held(scan_code, extended);
            if let Some(f) = mod_flag {
                f.store(false, Ordering::Relaxed);
            }
            send_key(scan_code, extended, false);
            LL_SWALLOW_COUNT.fetch_add(1, Ordering::Relaxed);
            record_ll_diag(vk, w_param, kb.flags, fg, 10);
            return 1;
        }
        if was_phys_mod {
            // Modifier was released remotely during a local `Ctrl+Alt+*` hotkey; swallow its final
            // physical KeyUp cleanly so local Windows never activates the menu bar on bare `Alt Up`.
            let _ = clear_pre_grab_vk(vk);
            LL_SWALLOW_COUNT.fetch_add(1, Ordering::Relaxed);
            record_ll_diag(vk, w_param, kb.flags, fg, 10);
            return 1;
        }

        // Key was already down BEFORE the Viewer window gained focus (SDL2 pre-hook release rule):
        // let the release pass through locally so Windows does not get a stuck modifier. Post
        // local `Win` masking off-hook onto the UI thread so `SendInput` never runs inside `ll_kbd_proc`.
        let was_pre_grab = clear_pre_grab_vk(vk);
        if is_win && was_pre_grab {
            send_viewport_event(super::ViewportEvent::SendLocalWinMask);
        }
        record_ll_diag(vk, w_param, kb.flags, fg, 11);
        CallNextHookEx(0, code, w_param, l_param)
    }

    fn spawn_dedicated_hook_thread(my_pid: u32) {
        if HOOK_THREAD_SPAWNED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let generation = HOOK_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
        LL_PROBE_SEEN.store(false, Ordering::Release);

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<bool>(1);
        let spawn_res = std::thread::Builder::new()
            .name("viewer-kbd-hook".into())
            .spawn(move || unsafe {
                // Force Win32 thread message-queue creation BEFORE installing hook & publishing TID.
                let mut init_msg = Msg::default();
                let _ = PeekMessageW(&mut init_msg, 0, WM_USER, WM_USER, PM_NOREMOVE);

                let tid = GetCurrentThreadId();
                let (raw_kbd_removed, raw_devs) = unregister_keyboard_raw_input();
                // Exact `v0.2.127` / RustDesk `rdev` / `LlProbe2` order: `hmod = NULL` first,
                // fallback to `GetModuleHandleW(NULL)`.
                let (mut hook, hmod, err) = install_ll_hook_handle(false);
                if hook == 0 {
                    tracing::warn!(
                        "SetWindowsHookExW(WH_KEYBOARD_LL) failed on dedicated thread (err={err}, hmod=0x{hmod:X}); Win/Alt+Tab grab inactive"
                    );
                    HOOK_ACTIVE.store(false, Ordering::Release);
                    HOOK_HANDLE_VAL.store(0, Ordering::Release);
                    HOOK_THREAD_ID.store(0, Ordering::Release);
                    HOOK_MODE.store(MODE_NONE, Ordering::Release);
                    HOOK_THREAD_SPAWNED.store(false, Ordering::Release);
                    let _ = ready_tx.send(false);
                    return;
                }
                HOOK_MODE.store(MODE_DEDICATED_THREAD, Ordering::Release);
                HOOK_THREAD_ID.store(tid, Ordering::Release);
                HOOK_HANDLE_VAL.store(hook, Ordering::Release);
                HOOK_ACTIVE.store(true, Ordering::Release);
                LAST_REHOOK_MS.store(GetTickCount64(), Ordering::Relaxed);
                snapshot_pre_grab_keys();
                let _ = ready_tx.send(true);
                let elevated = is_process_elevated_win32();
                tracing::info!(
                    "Viewer WH_KEYBOARD_LL installed on dedicated thread (PID={my_pid}, TID={tid}, hmod=0x{hmod:X}, hhook=0x{hook:X}, elevated={elevated}, raw_kbd_removed={raw_kbd_removed}, raw_devs={raw_devs})"
                );
                spawn_live_hook_probe(generation, false);

                let mut msg = Msg::default();
                while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                    if msg.message == WM_QUIT {
                        break;
                    }
                    if msg.message == WM_REFRESH_LL_HOOK
                        && CAPTURE_ENABLED.load(Ordering::Relaxed)
                        && !MODAL_OPEN.load(Ordering::Relaxed)
                        && !any_hook_key_held()
                    {
                        let (fresh, _, repin_err) = install_ll_hook_handle(false);
                        if fresh != 0 {
                            if hook != 0 {
                                let _ = UnhookWindowsHookEx(hook);
                            }
                            hook = fresh;
                            HOOK_HANDLE_VAL.store(hook, Ordering::Release);
                            HOOK_ACTIVE.store(true, Ordering::Release);
                            LAST_REHOOK_MS.store(GetTickCount64(), Ordering::Relaxed);
                            REPIN_COUNT.fetch_add(1, Ordering::Relaxed);
                        } else {
                            tracing::warn!(
                                "SetWindowsHookExW(WH_KEYBOARD_LL) dedicated re-pin failed (err={repin_err}); keeping existing hook"
                            );
                        }
                        continue;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                if hook != 0 {
                    let _ = UnhookWindowsHookEx(hook);
                }
                HOOK_HANDLE_VAL.store(0, Ordering::Release);
                HOOK_ACTIVE.store(false, Ordering::Release);
                HOOK_THREAD_ID.store(0, Ordering::Release);
                HOOK_MODE.store(MODE_NONE, Ordering::Release);
                HOOK_THREAD_SPAWNED.store(false, Ordering::Release);
            });
        if spawn_res.is_err() {
            HOOK_THREAD_SPAWNED.store(false, Ordering::Release);
            return;
        }
        let _ = ready_rx.recv_timeout(std::time::Duration::from_millis(120));
    }

    /// Must be called on the `winit` UI thread (after `GpuVideoState::new` completes).
    pub fn start_for_window(
        window: &Window,
        tx: &UnboundedSender<InputEvent>,
        proxy: Option<&super::ViewportProxy>,
    ) {
        let my_pid = unsafe { GetCurrentProcessId() };
        TARGET_PID.store(my_pid, Ordering::Release);
        let hwnd = super::win32_viewport::window_hwnd(window).unwrap_or(0);
        if hwnd != 0 {
            TARGET_HWND.store(hwnd, Ordering::Release);
        }
        if HOOK_MODE.load(Ordering::Acquire) != MODE_NONE {
            return;
        }
        MODAL_OPEN.store(false, Ordering::Relaxed);
        WINIT_FOCUSED.store(true, Ordering::Release);

        let cell = INPUT_TX.get_or_init(|| RwLock::new(None));
        if let Ok(mut g) = cell.write() {
            *g = Some(tx.clone());
        }
        if let Some(p) = proxy {
            let pcell = VIEWPORT_PROXY.get_or_init(|| RwLock::new(None));
            if let Ok(mut g) = pcell.write() {
                *g = Some(p.clone());
            }
        }

        // Primary architecture (SDL2 / Moonlight / CrossDesk): install `WH_KEYBOARD_LL` directly
        // on the `winit` UI thread (which already owns `hwnd` and pumps Win32 messages continuously).
        // Always ensure keyboard Raw Input is unregistered first so `WH_KEYBOARD_LL` is never
        // silently bypassed when this viewport window is foreground.
        unsafe {
            let ui_tid = GetCurrentThreadId();
            let (raw_kbd_removed, raw_devs) = unregister_keyboard_raw_input();
            let (hook, hmod, err) = install_ll_hook_handle(true);
            if hook != 0 {
                let generation = HOOK_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
                LL_PROBE_SEEN.store(false, Ordering::Release);
                UI_HOOK_HANDLE.store(hook, Ordering::Release);
                UI_HOOK_TID.store(ui_tid, Ordering::Release);
                HOOK_HANDLE_VAL.store(hook, Ordering::Release);
                HOOK_MODE.store(MODE_UI_THREAD, Ordering::Release);
                HOOK_ACTIVE.store(true, Ordering::Release);
                LAST_REHOOK_MS.store(GetTickCount64(), Ordering::Relaxed);
                snapshot_pre_grab_keys();
                let elevated = is_process_elevated_win32();
                tracing::info!(
                    "Viewer WH_KEYBOARD_LL installed on UI thread (PID={my_pid}, TID={ui_tid}, hwnd=0x{hwnd:X}, hmod=0x{hmod:X}, hhook=0x{hook:X}, elevated={elevated}, raw_kbd_removed={raw_kbd_removed}, raw_devs={raw_devs})"
                );
                spawn_live_hook_probe(generation, true);
                return;
            }
            tracing::warn!(
                "SetWindowsHookExW(WH_KEYBOARD_LL) failed on UI thread (err={err}, hmod=0x{hmod:X}); trying dedicated hook thread"
            );
        }
        spawn_dedicated_hook_thread(my_pid);
    }

    /// Must be called on the `winit` UI thread when the UI-thread self-probe reports no callback.
    pub fn fallback_to_dedicated_thread() {
        if HOOK_MODE.load(Ordering::Acquire) != MODE_UI_THREAD {
            return;
        }
        unsafe {
            let old = UI_HOOK_HANDLE.swap(0, Ordering::AcqRel);
            if old != 0 {
                let _ = UnhookWindowsHookEx(old);
            }
        }
        UI_HOOK_TID.store(0, Ordering::Release);
        HOOK_HANDLE_VAL.store(0, Ordering::Release);
        HOOK_ACTIVE.store(false, Ordering::Release);
        HOOK_MODE.store(MODE_NONE, Ordering::Release);
        let my_pid = TARGET_PID.load(Ordering::Acquire);
        spawn_dedicated_hook_thread(my_pid);
    }

    pub fn mask_local_win_without_rehook() {
        unsafe {
            send_local_mask_key();
        }
    }

    pub fn note_winit_key_leak_once(scan_code: u16, extended: bool) {
        if WINIT_LEAK_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < 8 {
            let (last_vk, last_wp, last_fl, last_fg, last_branch) =
                super::unpack_ll_diag(LL_LAST_DIAG.load(Ordering::Relaxed));
            let mode_str = match HOOK_MODE.load(Ordering::Acquire) {
                MODE_UI_THREAD => "ui",
                MODE_DEDICATED_THREAD => "bg",
                _ => "none",
            };
            let fg_hwnd = unsafe { GetForegroundWindow() };
            let mut fg_pid: u32 = 0;
            if fg_hwnd != 0 {
                unsafe {
                    GetWindowThreadProcessId(fg_hwnd, &mut fg_pid);
                }
            }
            tracing::warn!(
                "Key leaked past WH_KEYBOARD_LL into winit (sc=0x{:02X} ext={} mode={} hhook=0x{:X} ll_calls={} ll_swallows={} last_vk=0x{:02X} last_wp=0x{:X} last_fl=0x{:02X} last_fg={} last_branch={} fg={} fg_hwnd=0x{:X} target_hwnd=0x{:X} fg_pid={} my_pid={} repins={}); scheduling re-pin after key up",
                scan_code,
                extended,
                mode_str,
                HOOK_HANDLE_VAL.load(Ordering::Acquire),
                LL_CALL_COUNT.load(Ordering::Relaxed),
                LL_SWALLOW_COUNT.load(Ordering::Relaxed),
                last_vk,
                last_wp,
                last_fl,
                last_fg,
                last_branch,
                unsafe { is_viewer_foreground() },
                fg_hwnd,
                TARGET_HWND.load(Ordering::Acquire),
                fg_pid,
                TARGET_PID.load(Ordering::Acquire),
                REPIN_COUNT.load(Ordering::Relaxed),
            );
        }
    }

    pub fn request_rehook_if_idle() {
        if any_hook_key_held()
            || !CAPTURE_ENABLED.load(Ordering::Relaxed)
            || MODAL_OPEN.load(Ordering::Relaxed)
        {
            return;
        }
        let now = unsafe { GetTickCount64() };
        let prev = LAST_REHOOK_MS.load(Ordering::Relaxed);
        if !super::should_repin_ll_hook_on_focus(now, prev) {
            return;
        }
        LAST_REHOOK_MS.store(now, Ordering::Relaxed);

        match HOOK_MODE.load(Ordering::Acquire) {
            MODE_UI_THREAD => unsafe {
                if GetCurrentThreadId() != UI_HOOK_TID.load(Ordering::Acquire) {
                    return;
                }
                let (fresh, _, err) = install_ll_hook_handle(true);
                if fresh != 0 {
                    let old = UI_HOOK_HANDLE.swap(fresh, Ordering::AcqRel);
                    if old != 0 {
                        let _ = UnhookWindowsHookEx(old);
                    }
                    HOOK_HANDLE_VAL.store(fresh, Ordering::Release);
                    HOOK_ACTIVE.store(true, Ordering::Release);
                    REPIN_COUNT.fetch_add(1, Ordering::Relaxed);
                } else {
                    tracing::warn!(
                        "SetWindowsHookExW(WH_KEYBOARD_LL) UI re-pin failed (err={err}); keeping existing hook"
                    );
                }
            },
            MODE_DEDICATED_THREAD => {
                let tid = HOOK_THREAD_ID.load(Ordering::Acquire);
                if tid != 0 {
                    unsafe {
                        let _ = PostThreadMessageW(tid, WM_REFRESH_LL_HOOK, 0, 0);
                    }
                }
            }
            _ => {}
        }
    }

    /// Returns the user-visible toggle state (`CAPTURE_ENABLED`, default `true`), even before
    /// `start_for_window()` finishes installing `WH_KEYBOARD_LL` after DX12 shader compilation.
    pub fn is_capture_enabled() -> bool {
        CAPTURE_ENABLED.load(Ordering::Relaxed)
    }

    pub fn is_grabbing() -> bool {
        CAPTURE_ENABLED.load(Ordering::Relaxed)
            && !MODAL_OPEN.load(Ordering::Relaxed)
            && HOOK_ACTIVE.load(Ordering::Acquire)
            && HOOK_MODE.load(Ordering::Acquire) != MODE_NONE
    }

    pub fn is_hook_active() -> bool {
        is_grabbing()
    }

    pub fn is_modifier_latched(code: winit::keyboard::KeyCode) -> bool {
        use winit::keyboard::KeyCode;
        match code {
            KeyCode::SuperLeft => LWIN_HELD.load(Ordering::Relaxed),
            KeyCode::SuperRight => RWIN_HELD.load(Ordering::Relaxed),
            KeyCode::AltLeft => LALT_HELD.load(Ordering::Relaxed),
            KeyCode::AltRight => RALT_HELD.load(Ordering::Relaxed),
            KeyCode::ControlLeft => LCTRL_HELD.load(Ordering::Relaxed),
            KeyCode::ControlRight => RCTRL_HELD.load(Ordering::Relaxed),
            KeyCode::ShiftLeft => LSHIFT_HELD.load(Ordering::Relaxed),
            KeyCode::ShiftRight => RSHIFT_HELD.load(Ordering::Relaxed),
            _ => false,
        }
    }

    pub fn toggle_capture() -> bool {
        let prev = CAPTURE_ENABLED.load(Ordering::Relaxed);
        let next = !prev;
        CAPTURE_ENABLED.store(next, Ordering::Relaxed);
        if !next {
            clear_all_phys_modifiers();
            release_all_hook_keys();
        } else {
            unsafe {
                snapshot_pre_grab_keys();
            }
        }
        next
    }

    pub fn set_modal_open(open: bool) {
        let prev = MODAL_OPEN.swap(open, Ordering::Relaxed);
        if open {
            clear_all_phys_modifiers();
            release_all_hook_keys();
        } else if prev
            && WINIT_FOCUSED.load(Ordering::Acquire)
            && CAPTURE_ENABLED.load(Ordering::Relaxed)
        {
            unsafe {
                snapshot_pre_grab_keys();
            }
        }
    }

    pub fn on_focus_changed_with_modal(focused: bool, modal_open: bool) {
        MODAL_OPEN.store(modal_open, Ordering::Relaxed);
        on_focus_changed(focused && !modal_open);
    }

    pub fn on_focus_changed(focused: bool) {
        WINIT_FOCUSED.store(focused, Ordering::Release);
        release_all_hook_keys();
        if !focused {
            clear_all_phys_modifiers();
            WAS_BLURRED.store(true, Ordering::Release);
        } else {
            unsafe {
                snapshot_pre_grab_keys();
            }
            // Only re-pin LIFO #1 after an actual blur->focus transition (never on initial startup
            // focus!), keeping hook churn at zero during normal sessions while reclaiming priority
            // if the user switched away to another remote app and back.
            if WAS_BLURRED.swap(false, Ordering::AcqRel)
                && CAPTURE_ENABLED.load(Ordering::Relaxed)
                && !MODAL_OPEN.load(Ordering::Relaxed)
            {
                request_rehook_if_idle();
            }
        }
    }

    pub fn uninstall() {
        HOOK_GENERATION.fetch_add(1, Ordering::AcqRel);
        MODAL_OPEN.store(true, Ordering::Relaxed);
        WINIT_FOCUSED.store(false, Ordering::Release);
        release_all_hook_keys();
        TARGET_HWND.store(0, Ordering::Release);
        TARGET_PID.store(0, Ordering::Release);
        HOOK_ACTIVE.store(false, Ordering::Release);
        HOOK_HANDLE_VAL.store(0, Ordering::Release);
        let prev_mode = HOOK_MODE.swap(MODE_NONE, Ordering::AcqRel);
        if prev_mode == MODE_UI_THREAD {
            let old = UI_HOOK_HANDLE.swap(0, Ordering::AcqRel);
            UI_HOOK_TID.store(0, Ordering::Release);
            if old != 0 {
                unsafe {
                    let _ = UnhookWindowsHookEx(old);
                }
            }
        } else if prev_mode == MODE_DEDICATED_THREAD {
            let tid = HOOK_THREAD_ID.load(Ordering::Acquire);
            if tid != 0 {
                unsafe {
                    let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
                }
            }
        }
    }
}

/// Deterministic `winit::keyboard::PhysicalKey -> (PS/2 Set-1 scancode, extended)` translation
/// across Windows (fallback), macOS, and Linux (Wayland/Niri/X11) Viewers so remote Hosts always
/// receive exact IBM PC Set-1 scan codes instead of platform-native Apple or Linux XKB codes.
fn physical_key_to_ps2_set1(key: PhysicalKey, mac_swap_cmd_ctrl: bool) -> Option<(u16, bool)> {
    use winit::keyboard::NativeKeyCode;
    match key {
        PhysicalKey::Code(code) => keycode_to_ps2_set1(code, mac_swap_cmd_ctrl),
        PhysicalKey::Unidentified(NativeKeyCode::Xkb(xkb)) => {
            let evdev = xkb.checked_sub(8)?;
            match evdev {
                1..=88 => Some((evdev as u16, false)),
                96 => Some((0x1C, true)),  // KEY_KPENTER
                97 => Some((0x1D, true)),  // KEY_RIGHTCTRL
                98 => Some((0x35, true)),  // KEY_KPSLASH
                99 => Some((0x37, true)),  // KEY_SYSRQ
                100 => Some((0x38, true)), // KEY_RIGHTALT
                102 => Some((0x47, true)), // KEY_HOME
                103 => Some((0x48, true)), // KEY_UP
                104 => Some((0x49, true)), // KEY_PAGEUP
                105 => Some((0x4B, true)), // KEY_LEFT
                106 => Some((0x4D, true)), // KEY_RIGHT
                107 => Some((0x4F, true)), // KEY_END
                108 => Some((0x50, true)), // KEY_DOWN
                109 => Some((0x51, true)), // KEY_PAGEDOWN
                110 => Some((0x52, true)), // KEY_INSERT
                111 => Some((0x53, true)), // KEY_DELETE
                119 => Some((0x45, false)), // KEY_PAUSE
                125 => Some((0x5B, true)), // KEY_LEFTMETA
                126 => Some((0x5C, true)), // KEY_RIGHTMETA
                127 => Some((0x5D, true)), // KEY_COMPOSE / ContextMenu
                _ => None,
            }
        }
        PhysicalKey::Unidentified(NativeKeyCode::Windows(raw)) => {
            let sc = raw & 0xFF;
            if sc == 0 {
                None
            } else {
                Some((sc, (raw & 0xE000) != 0 || matches!(sc, 0x5B | 0x5C | 0x5D)))
            }
        }
        PhysicalKey::Unidentified(NativeKeyCode::MacOS(vk)) => {
            let code = match vk {
                0x24 => KeyCode::Enter,
                0x30 => KeyCode::Tab,
                0x31 => KeyCode::Space,
                0x33 => KeyCode::Backspace,
                0x35 => KeyCode::Escape,
                0x36 => KeyCode::SuperRight,
                0x37 => KeyCode::SuperLeft,
                0x38 => KeyCode::ShiftLeft,
                0x3A => KeyCode::AltLeft,
                0x3B => KeyCode::ControlLeft,
                0x3C => KeyCode::ShiftRight,
                0x3D => KeyCode::AltRight,
                0x3E => KeyCode::ControlRight,
                0x75 => KeyCode::Delete,
                0x7B => KeyCode::ArrowLeft,
                0x7C => KeyCode::ArrowRight,
                0x7D => KeyCode::ArrowDown,
                0x7E => KeyCode::ArrowUp,
                _ => return None,
            };
            keycode_to_ps2_set1(code, mac_swap_cmd_ctrl)
        }
        _ => None,
    }
}

fn keycode_to_ps2_set1(code: KeyCode, mac_swap_cmd_ctrl: bool) -> Option<(u16, bool)> {
    let effective = if mac_swap_cmd_ctrl {
        match code {
            KeyCode::SuperLeft => KeyCode::ControlLeft,
            KeyCode::SuperRight => KeyCode::ControlRight,
            KeyCode::ControlLeft => KeyCode::SuperLeft,
            KeyCode::ControlRight => KeyCode::SuperRight,
            other => other,
        }
    } else {
        code
    };
    let res = match effective {
        KeyCode::Escape => (0x01, false),
        KeyCode::Digit1 => (0x02, false),
        KeyCode::Digit2 => (0x03, false),
        KeyCode::Digit3 => (0x04, false),
        KeyCode::Digit4 => (0x05, false),
        KeyCode::Digit5 => (0x06, false),
        KeyCode::Digit6 => (0x07, false),
        KeyCode::Digit7 => (0x08, false),
        KeyCode::Digit8 => (0x09, false),
        KeyCode::Digit9 => (0x0A, false),
        KeyCode::Digit0 => (0x0B, false),
        KeyCode::Minus => (0x0C, false),
        KeyCode::Equal => (0x0D, false),
        KeyCode::Backspace => (0x0E, false),
        KeyCode::Tab => (0x0F, false),
        KeyCode::KeyQ => (0x10, false),
        KeyCode::KeyW => (0x11, false),
        KeyCode::KeyE => (0x12, false),
        KeyCode::KeyR => (0x13, false),
        KeyCode::KeyT => (0x14, false),
        KeyCode::KeyY => (0x15, false),
        KeyCode::KeyU => (0x16, false),
        KeyCode::KeyI => (0x17, false),
        KeyCode::KeyO => (0x18, false),
        KeyCode::KeyP => (0x19, false),
        KeyCode::BracketLeft => (0x1A, false),
        KeyCode::BracketRight => (0x1B, false),
        KeyCode::Enter => (0x1C, false),
        KeyCode::ControlLeft => (0x1D, false),
        KeyCode::KeyA => (0x1E, false),
        KeyCode::KeyS => (0x1F, false),
        KeyCode::KeyD => (0x20, false),
        KeyCode::KeyF => (0x21, false),
        KeyCode::KeyG => (0x22, false),
        KeyCode::KeyH => (0x23, false),
        KeyCode::KeyJ => (0x24, false),
        KeyCode::KeyK => (0x25, false),
        KeyCode::KeyL => (0x26, false),
        KeyCode::Semicolon => (0x27, false),
        KeyCode::Quote => (0x28, false),
        KeyCode::Backquote => (0x29, false),
        KeyCode::ShiftLeft => (0x2A, false),
        KeyCode::Backslash => (0x2B, false),
        KeyCode::KeyZ => (0x2C, false),
        KeyCode::KeyX => (0x2D, false),
        KeyCode::KeyC => (0x2E, false),
        KeyCode::KeyV => (0x2F, false),
        KeyCode::KeyB => (0x30, false),
        KeyCode::KeyN => (0x31, false),
        KeyCode::KeyM => (0x32, false),
        KeyCode::Comma => (0x33, false),
        KeyCode::Period => (0x34, false),
        KeyCode::Slash => (0x35, false),
        KeyCode::ShiftRight => (0x36, false),
        KeyCode::NumpadMultiply => (0x37, false),
        KeyCode::AltLeft => (0x38, false),
        KeyCode::Space => (0x39, false),
        KeyCode::CapsLock => (0x3A, false),
        KeyCode::F1 => (0x3B, false),
        KeyCode::F2 => (0x3C, false),
        KeyCode::F3 => (0x3D, false),
        KeyCode::F4 => (0x3E, false),
        KeyCode::F5 => (0x3F, false),
        KeyCode::F6 => (0x40, false),
        KeyCode::F7 => (0x41, false),
        KeyCode::F8 => (0x42, false),
        KeyCode::F9 => (0x43, false),
        KeyCode::F10 => (0x44, false),
        KeyCode::NumLock => (0x45, true),
        KeyCode::ScrollLock => (0x46, false),
        KeyCode::Numpad7 => (0x47, false),
        KeyCode::Numpad8 => (0x48, false),
        KeyCode::Numpad9 => (0x49, false),
        KeyCode::NumpadSubtract => (0x4A, false),
        KeyCode::Numpad4 => (0x4B, false),
        KeyCode::Numpad5 => (0x4C, false),
        KeyCode::Numpad6 => (0x4D, false),
        KeyCode::NumpadAdd => (0x4E, false),
        KeyCode::Numpad1 => (0x4F, false),
        KeyCode::Numpad2 => (0x50, false),
        KeyCode::Numpad3 => (0x51, false),
        KeyCode::Numpad0 => (0x52, false),
        KeyCode::NumpadDecimal => (0x53, false),
        KeyCode::IntlBackslash => (0x56, false),
        KeyCode::F11 => (0x57, false),
        KeyCode::F12 => (0x58, false),
        KeyCode::NumpadEqual => (0x59, false),
        KeyCode::F13 => (0x64, false),
        KeyCode::F14 => (0x65, false),
        KeyCode::F15 => (0x66, false),
        KeyCode::F16 => (0x67, false),
        KeyCode::F17 => (0x68, false),
        KeyCode::F18 => (0x69, false),
        KeyCode::F19 => (0x6A, false),
        KeyCode::F20 => (0x6B, false),
        KeyCode::F21 => (0x6C, false),
        KeyCode::F22 => (0x6D, false),
        KeyCode::F23 => (0x6E, false),
        KeyCode::F24 => (0x76, false),
        KeyCode::NumpadEnter => (0x1C, true),
        KeyCode::ControlRight => (0x1D, true),
        KeyCode::NumpadDivide => (0x35, true),
        KeyCode::PrintScreen => (0x37, true),
        KeyCode::AltRight => (0x38, true),
        KeyCode::Pause => (0x45, false),
        KeyCode::Home => (0x47, true),
        KeyCode::ArrowUp => (0x48, true),
        KeyCode::PageUp => (0x49, true),
        KeyCode::ArrowLeft => (0x4B, true),
        KeyCode::ArrowRight => (0x4D, true),
        KeyCode::End => (0x4F, true),
        KeyCode::ArrowDown => (0x50, true),
        KeyCode::PageDown => (0x51, true),
        KeyCode::Insert => (0x52, true),
        KeyCode::Delete => (0x53, true),
        KeyCode::SuperLeft => (0x5B, true),
        KeyCode::SuperRight => (0x5C, true),
        KeyCode::ContextMenu => (0x5D, true),
        _ => return None,
    };
    Some(res)
}
