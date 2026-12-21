//! Native Win32 (`WinSta0\Default`) clipboard engine for text, lossless images, and `CF_HDROP` files.
//!
//! Why we bypass `arboard` / `clipboard-win` on Windows:
//! 1. `arboard 3.7.0`'s `Set::file_list` omits `EmptyClipboard()` before `SetClipboardData(CF_HDROP)`
//!    and omits `"Preferred DropEffect"` (`DROPEFFECT_COPY`), causing `CF_HDROP` writes to fail or
//!    leave stale text formats owning the clipboard in Explorer / WeChat / QQ / DingTalk.
//! 2. `clipboard-win 5.5.0` opens the clipboard with `HWND = NULL` (which causes `EmptyClipboard()`
//!    to set clipboard owner to `NULL`, breaking GDI `CF_DIB <-> CF_BITMAP` synthesis per MSDN) and
//!    calls `ImpersonateAnonymousToken` during `CloseClipboard()`, interfering with `OleGetClipboard`
//!    on hardened Windows 10/11 systems.
//! 3. `arboard`'s `Get::image` only reads `"PNG"` and `CF_DIBV5` via `image::BmpDecoder`, failing on
//!    standard `CF_DIB`, GDI-synthesized `BI_BITFIELDS` `CF_DIBV5` with trailing masks, top-down DIBs,
//!    `"image/png"`, `"JFIF"`, `CF_BITMAP`, and 32-bpp `0x00RRGGBB` GDI screenshots (turning them
//!    transparent), while `Set::image` omits standard 40-byte `BI_RGB` `CF_DIB`.
//! 4. Inspecting all formats via `EnumClipboardFormats(0)` inside a SINGLE `OpenClipboard(owner_hwnd)`
//!    transaction eliminates 3x open/close races and preserves the source app's true format priority.

use crate::{
    clipboard::{
        decode_png_to_rgba, encode_rgba_to_png, files_metadata_fingerprint, is_under_staging_root,
        preflight_lazy_file_selection, rgba_fingerprint, ClipboardFingerprint, ClipboardItem,
        LazyClipboardProvider,
    },
    dib_codec::{
        build_cf_dib, build_cf_dibv5, build_cf_hdrop_payload, parse_bmp_file_to_rgba,
        parse_dib_to_rgba, select_clipboard_kind, ClipboardFormatChoice,
    },
    win_ole_clipboard::WinOleClipboardHost,
};
use aether_proto::{
    LazyClipboardFileMeta, MAX_CLIPBOARD_IMAGE_PIXELS, MAX_CLIPBOARD_IMAGE_PNG_BYTES,
    MAX_CLIPBOARD_TEXT_BYTES,
};
use std::{
    cell::Cell,
    ffi::c_void,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Once,
    },
    thread,
    time::{Duration, Instant},
};
use windows::{
    core::{w, PCWSTR},
    Win32::{
        Foundation::{GENERIC_READ, GlobalFree, HANDLE, HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM},
        Graphics::{
            Gdi::{
                GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
                BI_RGB, DIB_RGB_COLORS, HBITMAP, HGDIOBJ,
            },
            Imaging::{
                CLSID_WICImagingFactory, GUID_WICPixelFormat32bppRGBA, IWICPalette,
                IWICImagingFactory, WICBitmapDitherTypeNone, WICBitmapPaletteTypeCustom,
                WICDecodeMetadataCacheOnDemand,
            },
        },
        System::{
            Com::{CoCreateInstance, CLSCTX_INPROC_SERVER},
            DataExchange::{
                AddClipboardFormatListener, CloseClipboard, EmptyClipboard, EnumClipboardFormats,
                GetClipboardData, GetClipboardOwner, OpenClipboard, RegisterClipboardFormatW,
                RemoveClipboardFormatListener, SetClipboardData,
            },
            LibraryLoader::GetModuleHandleW,
            Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT},
            Ole::{CF_BITMAP, CF_DIB, CF_DIBV5, CF_HDROP, CF_UNICODETEXT, DROPEFFECT_COPY},
        },
        UI::{
            Shell::{DragQueryFileW, HDROP},
            WindowsAndMessaging::{
                ChangeWindowMessageFilterEx, CreateWindowExW, DefWindowProcW, DestroyWindow,
                DispatchMessageW, PeekMessageW, RegisterClassW, TranslateMessage, HWND_MESSAGE,
                MSG, MSGFLT_ALLOW, PM_REMOVE, WM_CLIPBOARDUPDATE, WNDCLASSW,
            },
        },
    },
};

const OPEN_CLIPBOARD_WRITE_ATTEMPTS: usize = 12;
const OPEN_CLIPBOARD_WRITE_BACKOFF: Duration = Duration::from_millis(12);
const OPEN_CLIPBOARD_READ_ATTEMPTS: usize = 8;
const OPEN_CLIPBOARD_READ_BACKOFF: Duration = Duration::from_millis(10);
const DESKTOP_REBIND_CHECK_INTERVAL: Duration = Duration::from_millis(500);

static NEXT_WIN_CLIP_BRIDGE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_win_clip_bridge_id() -> u64 {
    let pid = u64::from(std::process::id());
    let seq = NEXT_WIN_CLIP_BRIDGE_SEQ.fetch_add(1, Ordering::Relaxed);
    ((pid & 0xFFFF_FFFF) << 32) | (seq & 0xFFFF_FFFF).max(1)
}

thread_local! {
    static WM_CLIPBOARD_UPDATED: Cell<bool> = const { Cell::new(false) };
}

#[link(name = "user32")]
extern "system" {
    fn OpenInputDesktop(dw_flags: u32, f_inherit: i32, dw_desired_access: u32) -> isize;
    fn SetThreadDesktop(h_desktop: isize) -> i32;
    fn CloseDesktop(h_desktop: isize) -> i32;
    fn GetUserObjectInformationW(
        h_obj: isize,
        n_index: i32,
        pv_info: *mut c_void,
        n_length: u32,
        lpn_length_needed: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn WTSGetActiveConsoleSessionId() -> u32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

#[repr(C)]
struct WtsSessionInfoW {
    session_id: u32,
    win_station_name: *mut u16,
    state: i32,
}

#[link(name = "wtsapi32")]
extern "system" {
    fn WTSQueryUserToken(session_id: u32, ph_token: *mut *mut c_void) -> i32;
    fn WTSEnumerateSessionsW(
        h_server: *mut c_void,
        reserved: u32,
        version: u32,
        pp_session_info: *mut *mut WtsSessionInfoW,
        p_count: *mut u32,
    ) -> i32;
    fn WTSFreeMemory(p_memory: *mut c_void);
}

#[link(name = "advapi32")]
extern "system" {
    fn ImpersonateLoggedOnUser(h_token: *mut c_void) -> i32;
    fn RevertToSelf() -> i32;
}

const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
const DESKTOP_SWITCH_AND_IO: u32 = 0x01FF;
const UOI_NAME: i32 = 2;

unsafe fn query_desktop_name(hdesk: isize) -> String {
    let mut buf = [0u16; 128];
    let mut needed: u32 = 0;
    if GetUserObjectInformationW(
        hdesk,
        UOI_NAME,
        buf.as_mut_ptr().cast::<c_void>(),
        (buf.len() * 2) as u32,
        &mut needed,
    ) != 0
    {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    } else {
        String::new()
    }
}

unsafe fn open_live_input_desktop() -> isize {
    let mut hdesk = OpenInputDesktop(0, 0, GENERIC_ALL_ACCESS);
    if hdesk == 0 {
        hdesk = OpenInputDesktop(0, 0, DESKTOP_SWITCH_AND_IO);
    }
    hdesk
}

pub(crate) unsafe fn active_interactive_session_id() -> Option<u32> {
    let mut infos: *mut WtsSessionInfoW = std::ptr::null_mut();
    let mut count: u32 = 0;
    if WTSEnumerateSessionsW(std::ptr::null_mut(), 0, 1, &mut infos, &mut count) != 0
        && !infos.is_null()
    {
        let slice = std::slice::from_raw_parts(infos, count as usize);
        // `WTSActive == 0`; prefer active interactive session (covers both Console and RDP).
        let active_sid = slice
            .iter()
            .find(|s| s.state == 0 && s.session_id != 0 && s.session_id != 0xFFFF_FFFF)
            .map(|s| s.session_id);
        WTSFreeMemory(infos.cast::<c_void>());
        if active_sid.is_some() {
            return active_sid;
        }
    }
    let console_sid = WTSGetActiveConsoleSessionId();
    (console_sid != 0xFFFF_FFFF).then_some(console_sid)
}

/// Scoped RAII guard that temporarily impersonates the active interactive user on the calling thread
/// when running under `NT AUTHORITY\SYSTEM` (`AetherDeskSvc --headless-host`). No-op for normal
/// interactive user processes (`WTSQueryUserToken` fails cleanly with `ERROR_PRIVILEGE_NOT_HELD`).
pub(crate) struct ConsoleUserImpersonationGuard {
    token: *mut c_void,
}

impl ConsoleUserImpersonationGuard {
    pub fn try_enter() -> Option<Self> {
        unsafe {
            let active_sid = active_interactive_session_id()?;
            let mut raw_token: *mut c_void = std::ptr::null_mut();
            if WTSQueryUserToken(active_sid, &mut raw_token) == 0 || raw_token.is_null() {
                return None;
            }
            if ImpersonateLoggedOnUser(raw_token) == 0 {
                let _ = CloseHandle(raw_token);
                return None;
            }
            Some(Self { token: raw_token })
        }
    }
}

impl Drop for ConsoleUserImpersonationGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = RevertToSelf();
            if !self.token.is_null() {
                let _ = CloseHandle(self.token);
            }
        }
    }
}

pub(crate) enum WinClipboardRead {
    /// Another application currently holds `OpenClipboard`; caller MUST NOT advance `last_seq`
    /// so the change is retried cleanly on the next tick.
    Busy,
    /// Clipboard is currently owned by our own hidden `HWND_MESSAGE` window (remote apply).
    OwnedBySelf,
    /// Clipboard is empty or holds only unsupported formats.
    Empty,
    /// Successfully captured clipboard fingerprint + optional outgoing item.
    Captured(ClipboardFingerprint, Option<ClipboardItem>),
}

struct OpenClipboardGuard;

impl OpenClipboardGuard {
    /// Opens the Windows clipboard for writing (`EmptyClipboard` + `SetClipboardData`), passing
    /// our concrete `HWND_MESSAGE` owner window so GDI `CF_DIB <-> CF_BITMAP` synthesis works.
    /// Falls back to `HWND(NULL)` on the final attempts if the owner HWND is transiently rejected.
    fn open_for_write(owner_hwnd: HWND) -> Result<Self, windows::core::Error> {
        let mut last_err = None;
        for attempt in 0..OPEN_CLIPBOARD_WRITE_ATTEMPTS {
            unsafe {
                let target_hwnd = if attempt + 2 >= OPEN_CLIPBOARD_WRITE_ATTEMPTS {
                    HWND::default()
                } else {
                    owner_hwnd
                };
                match OpenClipboard(target_hwnd) {
                    Ok(()) => return Ok(Self),
                    Err(err) => {
                        last_err = Some(err);
                        if attempt + 1 < OPEN_CLIPBOARD_WRITE_ATTEMPTS {
                            pump_thread_messages();
                            thread::sleep(OPEN_CLIPBOARD_WRITE_BACKOFF);
                        }
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(windows::core::Error::from_win32))
    }

    /// Opens the Windows clipboard strictly for read-only inspection (`EnumClipboardFormats` +
    /// `GetClipboardData`; never calls `EmptyClipboard`). Uses short bounded retries (4 x 8 ms)
    /// while pumping thread messages so brief locks held by Explorer / Chrome / Excel / WeChat /
    /// `cbdhsvc` never drop Host->Viewer clipboard reads.
    fn open_for_read(_owner_hwnd: HWND) -> Result<Self, windows::core::Error> {
        let mut last_err = None;
        for attempt in 0..OPEN_CLIPBOARD_READ_ATTEMPTS {
            unsafe {
                match OpenClipboard(HWND::default()) {
                    Ok(()) => return Ok(Self),
                    Err(err) => {
                        last_err = Some(err);
                        if attempt + 1 < OPEN_CLIPBOARD_READ_ATTEMPTS {
                            pump_thread_messages();
                            thread::sleep(OPEN_CLIPBOARD_READ_BACKOFF);
                        }
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(windows::core::Error::from_win32))
    }
}

impl Drop for OpenClipboardGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

unsafe extern "system" fn clip_owner_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CLIPBOARDUPDATE {
        WM_CLIPBOARD_UPDATED.with(|flag| flag.set(true));
        return LRESULT(0);
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn pump_thread_messages() {
    unsafe {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn register_format(name: &str) -> u32 {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { RegisterClipboardFormatW(PCWSTR(wide.as_ptr())) }
}

unsafe fn set_hglobal_bytes(format: u32, bytes: &[u8]) -> anyhow::Result<()> {
    if format == 0 {
        anyhow::bail!("cannot SetClipboardData for unregistered format 0");
    }
    let hglobal = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len().max(1))?;
    let dst = GlobalLock(hglobal) as *mut u8;
    if dst.is_null() {
        let _ = GlobalFree(hglobal);
        anyhow::bail!("GlobalLock returned null for format {format}");
    }
    if !bytes.is_empty() {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
    }
    let _ = GlobalUnlock(hglobal);

    if let Err(err) = SetClipboardData(format, HANDLE(hglobal.0)) {
        let _ = GlobalFree(hglobal);
        anyhow::bail!("SetClipboardData(fmt={format}) failed: {err}");
    }
    // Ownership of `hglobal` transferred to the Windows clipboard subsystem.
    Ok(())
}

unsafe fn read_hglobal_bytes(format: u32, max_bytes: usize) -> Option<Vec<u8>> {
    if format == 0 {
        return None;
    }
    let handle = GetClipboardData(format).ok()?;
    if handle.0.is_null() {
        return None;
    }
    let hglobal = HGLOBAL(handle.0);
    let size = GlobalSize(hglobal);
    if size == 0 || size > max_bytes {
        return None;
    }
    let ptr = GlobalLock(hglobal) as *const u8;
    if ptr.is_null() {
        return None;
    }
    let data = std::slice::from_raw_parts(ptr, size).to_vec();
    let _ = GlobalUnlock(hglobal);
    Some(data)
}

unsafe fn read_cf_unicodetext() -> Option<String> {
    let handle = GetClipboardData(CF_UNICODETEXT.0 as u32).ok()?;
    if handle.0.is_null() {
        return None;
    }
    let hglobal = HGLOBAL(handle.0);
    let byte_size = GlobalSize(hglobal);
    if byte_size < 2 || byte_size > MAX_CLIPBOARD_TEXT_BYTES * 4 + 4 {
        return None;
    }
    let ptr = GlobalLock(hglobal) as *const u16;
    if ptr.is_null() {
        return None;
    }
    let u16_cap = byte_size / 2;
    let slice = std::slice::from_raw_parts(ptr, u16_cap);
    let len = slice.iter().position(|&c| c == 0).unwrap_or(u16_cap);
    let text = String::from_utf16_lossy(&slice[..len]);
    let _ = GlobalUnlock(hglobal);
    Some(text)
}

unsafe fn read_cf_hdrop_paths() -> Option<Vec<PathBuf>> {
    use std::os::windows::ffi::OsStringExt;

    let handle = GetClipboardData(CF_HDROP.0 as u32).ok()?;
    if handle.0.is_null() {
        return None;
    }
    let hglobal = HGLOBAL(handle.0);
    let locked = GlobalLock(hglobal);
    if locked.is_null() {
        return None;
    }
    let hdrop = HDROP(handle.0);
    let count = DragQueryFileW(hdrop, u32::MAX, None);
    let mut paths = Vec::with_capacity(count.min(256) as usize);
    let mut buf: Vec<u16> = Vec::new();
    for idx in 0..count {
        let chars = DragQueryFileW(hdrop, idx, None);
        if chars == 0 {
            continue;
        }
        buf.resize((chars + 1) as usize, 0);
        let written = DragQueryFileW(hdrop, idx, Some(&mut buf));
        if written > 0 {
            let os = std::ffi::OsString::from_wide(&buf[..written as usize]);
            paths.push(PathBuf::from(os));
        }
    }
    let _ = GlobalUnlock(hglobal);
    if paths.is_empty() {
        None
    } else {
        Some(paths)
    }
}

unsafe fn read_hbitmap_to_rgba() -> anyhow::Result<(u32, u32, Vec<u8>)> {
    let handle = GetClipboardData(CF_BITMAP.0 as u32)?;
    if handle.0.is_null() {
        anyhow::bail!("CF_BITMAP handle is null");
    }
    let hbm = HBITMAP(handle.0);
    let mut bm = BITMAP::default();
    if GetObjectW(
        HGDIOBJ(hbm.0),
        std::mem::size_of::<BITMAP>() as i32,
        Some((&mut bm as *mut BITMAP).cast::<c_void>()),
    ) == 0
    {
        anyhow::bail!("GetObjectW(CF_BITMAP) failed");
    }
    if bm.bmWidth <= 0 || bm.bmHeight == 0 {
        anyhow::bail!("invalid CF_BITMAP dimensions {}x{}", bm.bmWidth, bm.bmHeight);
    }
    let width = bm.bmWidth as u32;
    let height = bm.bmHeight.unsigned_abs();
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_CLIPBOARD_IMAGE_PIXELS {
        anyhow::bail!("CF_BITMAP exceeds 64MP limit");
    }

    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: width as i32,
        biHeight: -(height as i32), // Request top-down 32-bpp BGRA directly from GDI
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        biSizeImage: (width * height * 4),
        ..Default::default()
    };

    let mut bgra = vec![0u8; (width as usize) * (height as usize) * 4];
    let hdc = GetDC(None);
    let lines = GetDIBits(
        hdc,
        hbm,
        0,
        height,
        Some(bgra.as_mut_ptr().cast::<c_void>()),
        &mut bmi,
        DIB_RGB_COLORS,
    );
    let _ = ReleaseDC(None, hdc);
    if lines == 0 {
        anyhow::bail!("GetDIBits(CF_BITMAP) failed");
    }

    let mut any_nonzero_alpha = false;
    for px in bgra.chunks_exact_mut(4) {
        px.swap(0, 2); // BGRA -> RGBA
        any_nonzero_alpha |= px[3] != 0;
    }
    if !any_nonzero_alpha {
        for px in bgra.chunks_exact_mut(4) {
            px[3] = 255;
        }
    }
    Ok((width, height, bgra))
}

unsafe fn decode_wic_converter_to_rgba(
    factory: &IWICImagingFactory,
    decoder: &windows::Win32::Graphics::Imaging::IWICBitmapDecoder,
) -> anyhow::Result<(u32, u32, Vec<u8>)> {
    let frame = decoder.GetFrame(0)?;
    let mut w = 0u32;
    let mut h = 0u32;
    frame.GetSize(&mut w, &mut h)?;
    let pixels = u64::from(w) * u64::from(h);
    if w == 0 || h == 0 || pixels > MAX_CLIPBOARD_IMAGE_PIXELS {
        anyhow::bail!("WIC image dimensions ({w}x{h}) out of bounds");
    }
    let converter = factory.CreateFormatConverter()?;
    let none_palette: Option<&IWICPalette> = None;
    converter.Initialize(
        &frame,
        &GUID_WICPixelFormat32bppRGBA,
        WICBitmapDitherTypeNone,
        none_palette,
        0.0,
        WICBitmapPaletteTypeCustom,
    )?;
    let stride = w
        .checked_mul(4)
        .ok_or_else(|| anyhow::anyhow!("WIC stride overflow"))?;
    let total = (stride as usize)
        .checked_mul(h as usize)
        .ok_or_else(|| anyhow::anyhow!("WIC buffer overflow"))?;
    let mut rgba = vec![0u8; total];
    converter.CopyPixels(std::ptr::null(), stride, &mut rgba)?;
    Ok((w, h, rgba))
}

unsafe fn decode_image_bytes_via_wic(bytes: &[u8]) -> anyhow::Result<(u32, u32, Vec<u8>)> {
    let factory: IWICImagingFactory =
        CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER)?;
    let stream = factory.CreateStream()?;
    stream.InitializeFromMemory(bytes)?;
    let decoder = factory.CreateDecoderFromStream(
        &stream,
        std::ptr::null(),
        WICDecodeMetadataCacheOnDemand,
    )?;
    decode_wic_converter_to_rgba(&factory, &decoder)
}

unsafe fn decode_image_file_for_companion_clipboard(
    path: &Path,
) -> Option<(u32, u32, Vec<u8>, Vec<u8>)> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase();
    if !matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "bmp" | "gif" | "webp" | "ico" | "tif" | "tiff"
    ) {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CLIPBOARD_IMAGE_PNG_BYTES as u64 {
        return None;
    }

    if ext == "png" {
        let raw_png = std::fs::read(path).ok()?;
        let (w, h, rgba) = decode_png_to_rgba(&raw_png).ok()?;
        return Some((w, h, rgba, raw_png));
    }
    if ext == "bmp" {
        let raw_bmp = std::fs::read(path).ok()?;
        if let Ok((w, h, rgba)) = parse_bmp_file_to_rgba(&raw_bmp) {
            if let Ok(png_bytes) = encode_rgba_to_png(w, h, &rgba) {
                return Some((w, h, rgba, png_bytes));
            }
        }
    }

    // Use built-in Windows Imaging Component (`windowscodecs.dll`) for `.jpg`/`.jpeg`/`.webp`/`.gif`/`.tif`
    let factory: IWICImagingFactory =
        CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER).ok()?;
    let wide_path: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let decoder = factory
        .CreateDecoderFromFilename(
            PCWSTR(wide_path.as_ptr()),
            None,
            GENERIC_READ,
            WICDecodeMetadataCacheOnDemand,
        )
        .ok()?;
    let (w, h, rgba) = decode_wic_converter_to_rgba(&factory, &decoder).ok()?;
    let png_bytes = encode_rgba_to_png(w, h, &rgba).ok()?;
    Some((w, h, rgba, png_bytes))
}

pub(crate) struct WinClipboardEngine {
    bridge_id: u64,
    hwnd: HWND,
    listener_registered: bool,
    /// Only `true` when running directly under `NT AUTHORITY\SYSTEM` (Lock Screen / fallback).
    /// Interactive user processes (Viewer, non-service Host, `--clipboard-helper`) stay permanently
    /// bound to their native `WinSta0\Default` desktop and NEVER destroy/recreate `self.hwnd`.
    enable_desktop_rebind: bool,
    attached_hdesk: isize,
    attached_desktop_name: String,
    last_failed_desktop: String,
    last_desktop_check: Instant,
    last_open_warn: Instant,
    fmt_png: u32,
    fmt_image_png: u32,
    fmt_jfif: u32,
    fmt_gif: u32,
    fmt_preferred_dropeffect: u32,
    fmt_can_upload_cloud: u32,
    fmt_aether_remote: u32,
    fmt_biff12: u32,
    fmt_biff8: u32,
    fmt_xml_spreadsheet: u32,
    fmt_csv: u32,
    fmt_rtf: u32,
    ole_host: WinOleClipboardHost,
}

impl WinClipboardEngine {
    unsafe fn create_owner_hwnd() -> anyhow::Result<(HWND, bool)> {
        static REGISTER_CLASS: Once = Once::new();
        let hinst: HINSTANCE = GetModuleHandleW(None).unwrap_or_default().into();
        let class_name = w!("AetherDeskClipboardOwnerWindow");
        REGISTER_CLASS.call_once(|| {
            let wc = WNDCLASSW {
                lpfnWndProc: Some(clip_owner_wnd_proc),
                hInstance: hinst,
                lpszClassName: class_name,
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);
        });

        let hwnd = CreateWindowExW(
            Default::default(),
            class_name,
            w!("AetherDesk Clipboard Owner"),
            Default::default(),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            None,
            hinst,
            None,
        )?;
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_CLIPBOARDUPDATE, MSGFLT_ALLOW, None);
        let listener_registered = AddClipboardFormatListener(hwnd).is_ok();
        Ok((hwnd, listener_registered))
    }

    unsafe fn destroy_owner_hwnd(&mut self) {
        if !self.hwnd.0.is_null() {
            if self.listener_registered {
                let _ = RemoveClipboardFormatListener(self.hwnd);
            }
            let _ = DestroyWindow(self.hwnd);
            self.hwnd = HWND::default();
            self.listener_registered = false;
        }
    }

    pub fn new() -> anyhow::Result<Self> {
        unsafe {
            let enable_desktop_rebind = crate::is_running_as_system();
            let mut attached_hdesk: isize = 0;
            let mut attached_desktop_name = String::new();
            let mut last_failed_desktop = String::new();
            if enable_desktop_rebind {
                let hdesk = open_live_input_desktop();
                if hdesk != 0 {
                    let name = query_desktop_name(hdesk);
                    if SetThreadDesktop(hdesk) != 0 {
                        attached_hdesk = hdesk;
                        attached_desktop_name = name;
                        tracing::info!(
                            "WinClipboardEngine (SYSTEM fallback) bound to desktop '{}'",
                            attached_desktop_name
                        );
                    } else {
                        let err = windows::core::Error::from_win32();
                        tracing::warn!(
                            "WinClipboardEngine initial SetThreadDesktop('{name}') failed: {err}"
                        );
                        last_failed_desktop = name;
                        let _ = CloseDesktop(hdesk);
                    }
                }
            }

            let ole_host = WinOleClipboardHost::init_sta();

            let (hwnd, listener_registered) = Self::create_owner_hwnd()?;
            if !listener_registered {
                tracing::warn!(
                    "WinClipboardEngine AddClipboardFormatListener failed: {}",
                    windows::core::Error::from_win32()
                );
            }
            WM_CLIPBOARD_UPDATED.with(|flag| flag.set(false));

            Ok(Self {
                bridge_id: next_win_clip_bridge_id(),
                hwnd,
                listener_registered,
                enable_desktop_rebind,
                attached_hdesk,
                attached_desktop_name,
                last_failed_desktop,
                last_desktop_check: Instant::now(),
                last_open_warn: Instant::now() - Duration::from_secs(10),
                fmt_png: register_format("PNG"),
                fmt_image_png: register_format("image/png"),
                fmt_jfif: register_format("JFIF"),
                fmt_gif: register_format("GIF"),
                fmt_preferred_dropeffect: register_format("Preferred DropEffect"),
                fmt_can_upload_cloud: register_format("CanUploadToCloudClipboard"),
                fmt_aether_remote: register_format("AetherDeskRemoteClipboard"),
                fmt_biff12: register_format("Biff12"),
                fmt_biff8: register_format("Biff8"),
                fmt_xml_spreadsheet: register_format("XML Spreadsheet"),
                fmt_csv: register_format("CSV"),
                fmt_rtf: register_format("Rich Text Format"),
                ole_host,
            })
        }
    }

    pub fn pump_events(&self) {
        pump_thread_messages();
    }

    pub fn take_clipboard_update_event(&self) -> bool {
        self.pump_events();
        WM_CLIPBOARD_UPDATED.with(|flag| flag.replace(false))
    }

    /// Rebinds the clipboard worker thread when running directly as `NT AUTHORITY\SYSTEM`
    /// across `Winlogon <-> Default` desktop switches. Strictly a no-op for interactive user
    /// processes (Viewer, non-service Host, `--clipboard-helper`) so `self.hwnd` is never torn down.
    pub fn ensure_on_active_input_desktop(&mut self) -> bool {
        if !self.enable_desktop_rebind {
            return false;
        }
        if self.last_desktop_check.elapsed() < DESKTOP_REBIND_CHECK_INTERVAL {
            return false;
        }
        self.last_desktop_check = Instant::now();
        unsafe {
            let hdesk = open_live_input_desktop();
            if hdesk == 0 {
                return false;
            }
            let live_name = query_desktop_name(hdesk);
            let need_switch = (self.attached_hdesk == 0 && live_name != self.last_failed_desktop)
                || (!live_name.is_empty() && live_name != self.attached_desktop_name);
            if !need_switch {
                let _ = CloseDesktop(hdesk);
                return false;
            }

            // Win32 forbids `SetThreadDesktop` while this thread owns any HWND.
            self.destroy_owner_hwnd();
            let switched = if SetThreadDesktop(hdesk) != 0 {
                let prev = self.attached_hdesk;
                self.attached_hdesk = hdesk;
                self.last_failed_desktop.clear();
                if !live_name.is_empty() {
                    self.attached_desktop_name = live_name.clone();
                }
                if prev != 0 && prev != hdesk {
                    let _ = CloseDesktop(prev);
                }
                tracing::info!(
                    "WinClipboardEngine rebound to active Windows desktop '{}'",
                    self.attached_desktop_name
                );
                true
            } else {
                let err = windows::core::Error::from_win32();
                tracing::warn!(
                    "WinClipboardEngine SetThreadDesktop('{live_name}') failed: {err}"
                );
                self.last_failed_desktop = live_name;
                let _ = CloseDesktop(hdesk);
                false
            };

            match Self::create_owner_hwnd() {
                Ok((hwnd, listener_registered)) => {
                    self.hwnd = hwnd;
                    self.listener_registered = listener_registered;
                }
                Err(err) => {
                    tracing::warn!(
                        "WinClipboardEngine failed to recreate owner HWND after desktop switch: {err:#}"
                    );
                }
            }
            switched
        }
    }

    /// Writes AetherDesk's per-bridge owner marker FIRST so our own session never echoes back
    /// its own writes, while OTHER connected remote sessions (cross-device copy-paste across
    /// multiple tabs or Viewer windows) recognize the foreign `bridge_id` and forward it cleanly!
    unsafe fn write_aether_owner_marker_first(&self) {
        let marker = self.bridge_id.to_le_bytes();
        if self.fmt_aether_remote != 0 {
            let _ = set_hglobal_bytes(self.fmt_aether_remote, &marker);
        }
    }

    /// Blocks Windows Cloud Clipboard (`cbdhsvc`) from re-uploading remote clipboard writes across
    /// Microsoft-account machines while preserving local OS clipboard & `Win+V` Clipboard History.
    unsafe fn write_cloud_exclusion_markers(&self) {
        let zero = 0u32.to_le_bytes();
        if self.fmt_can_upload_cloud != 0 {
            let _ = set_hglobal_bytes(self.fmt_can_upload_cloud, &zero);
        }
    }

    pub fn is_ole_active(&mut self) -> bool {
        self.ole_host.is_current_clipboard_owner()
    }

    pub fn clear_lazy_clipboard(&mut self) {
        self.ole_host.clear_if_owned();
    }

    pub fn set_lazy_image(
        &mut self,
        offer_id: u64,
        provider: Arc<dyn LazyClipboardProvider>,
    ) -> anyhow::Result<()> {
        let _ = self.ensure_on_active_input_desktop();
        self.pump_events();
        self.ole_host
            .set_lazy_image(self.bridge_id, offer_id, provider)
    }

    pub fn set_lazy_files(
        &mut self,
        offer_id: u64,
        entries: Vec<LazyClipboardFileMeta>,
        provider: Arc<dyn LazyClipboardProvider>,
    ) -> anyhow::Result<()> {
        let _ = self.ensure_on_active_input_desktop();
        self.pump_events();
        self.ole_host
            .set_lazy_files(self.bridge_id, offer_id, entries, provider)
    }

    pub fn set_text(&mut self, text: &str) -> anyhow::Result<()> {
        let _ = self.ensure_on_active_input_desktop();
        self.pump_events();
        self.ole_host.clear_if_owned();
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        wide.push(0);
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2) };

        let _guard = OpenClipboardGuard::open_for_write(self.hwnd)?;
        unsafe {
            EmptyClipboard()?;
            self.write_aether_owner_marker_first();
            set_hglobal_bytes(CF_UNICODETEXT.0 as u32, bytes)?;
            self.write_cloud_exclusion_markers();
        }
        Ok(())
    }

    pub fn set_image_png_and_rgba(
        &mut self,
        width: u32,
        height: u32,
        rgba: &[u8],
        png_bytes: &[u8],
    ) -> anyhow::Result<()> {
        let _ = self.ensure_on_active_input_desktop();
        self.pump_events();
        self.ole_host.clear_if_owned();
        // Pre-build DIB payloads outside `OpenClipboard` so the OS clipboard lock is held < 1 ms.
        let dibv5 = build_cf_dibv5(width, height, rgba)?;
        let dib40 = build_cf_dib(width, height, rgba)?;

        let _guard = OpenClipboardGuard::open_for_write(self.hwnd)?;
        unsafe {
            EmptyClipboard()?;
            self.write_aether_owner_marker_first();
            if self.fmt_png != 0 {
                set_hglobal_bytes(self.fmt_png, png_bytes)?;
            }
            if self.fmt_image_png != 0 {
                let _ = set_hglobal_bytes(self.fmt_image_png, png_bytes);
            }
            set_hglobal_bytes(CF_DIBV5.0 as u32, &dibv5)?;
            set_hglobal_bytes(CF_DIB.0 as u32, &dib40)?;
            self.write_cloud_exclusion_markers();
        }
        Ok(())
    }

    pub fn set_file_list(&mut self, valid_paths: &[PathBuf]) -> anyhow::Result<()> {
        let _ = self.ensure_on_active_input_desktop();
        self.pump_events();
        self.ole_host.clear_if_owned();
        let hdrop_bytes = build_cf_hdrop_payload(valid_paths)?;
        let drop_effect_copy = (DROPEFFECT_COPY.0).to_le_bytes();

        // When a single image file (e.g. WeChat copied image or Explorer `.png`/`.jpg`) is synced,
        // decode a companion bitmap before opening the clipboard so `Ctrl+V` works BOTH as a file
        // paste in Explorer/Desktop/WeChat AND as a bitmap paste in Paint/Word/Chrome/Web editors!
        let companion_img = if valid_paths.len() == 1 {
            unsafe { decode_image_file_for_companion_clipboard(&valid_paths[0]) }.and_then(
                |(w, h, rgba, png_bytes)| {
                    let dibv5 = build_cf_dibv5(w, h, &rgba).ok()?;
                    let dib40 = build_cf_dib(w, h, &rgba).ok()?;
                    Some((png_bytes, dibv5, dib40))
                },
            )
        } else {
            None
        };

        let _guard = OpenClipboardGuard::open_for_write(self.hwnd)?;
        unsafe {
            EmptyClipboard()?;
            self.write_aether_owner_marker_first();
            set_hglobal_bytes(CF_HDROP.0 as u32, &hdrop_bytes)?;
            if self.fmt_preferred_dropeffect != 0 {
                let _ = set_hglobal_bytes(self.fmt_preferred_dropeffect, &drop_effect_copy);
            }
            if let Some((png_bytes, dibv5, dib40)) = companion_img {
                if self.fmt_png != 0 {
                    let _ = set_hglobal_bytes(self.fmt_png, &png_bytes);
                }
                let _ = set_hglobal_bytes(CF_DIBV5.0 as u32, &dibv5);
                let _ = set_hglobal_bytes(CF_DIB.0 as u32, &dib40);
            }
            self.write_cloud_exclusion_markers();
        }
        Ok(())
    }

    pub fn snapshot(
        &mut self,
        allow_files: bool,
        staging_root: &Path,
        canon_staging_root: Option<&Path>,
        ignore_self_owner: bool,
    ) -> WinClipboardRead {
        let _ = self.ensure_on_active_input_desktop();
        self.pump_events();
        if !ignore_self_owner && self.ole_host.is_current_clipboard_owner() {
            return WinClipboardRead::OwnedBySelf;
        }
        if !ignore_self_owner && !self.hwnd.0.is_null() {
            if let Ok(owner) = unsafe { GetClipboardOwner() } {
                if owner == self.hwnd {
                    return WinClipboardRead::OwnedBySelf;
                }
            }
        }

        // CRITICAL: Never impersonate the interactive user's Medium-integrity UAC token across
        // Win32k/GDI/COM calls! Under `AetherDeskSvc` (`--headless-host`, `NT AUTHORITY\SYSTEM`,
        // `0x4000` + `uiAccess=1`), dropping the thread token to Medium (`0x2000`) before
        // `OpenClipboard(self.hwnd)` triggers Win32k UIPI `ERROR_ACCESS_DENIED` on the SYSTEM-owned
        // HWND and silently breaks all Host->Viewer text, image, and file reads. Read all in-memory
        // clipboard handles under the native token, close the clipboard immediately, and only
        // impersonate afterward as a filesystem fallback for per-user mapped/SMB network drives.
        let guard = match OpenClipboardGuard::open_for_read(self.hwnd) {
            Ok(g) => g,
            Err(err) => {
                self.last_desktop_check = Instant::now() - DESKTOP_REBIND_CHECK_INTERVAL;
                if self.last_open_warn.elapsed() >= Duration::from_secs(5) {
                    self.last_open_warn = Instant::now();
                    tracing::warn!("WinClipboardEngine::snapshot OpenClipboard failed: {err}");
                }
                return WinClipboardRead::Busy;
            }
        };

        let (
            is_other_aether_bridge_marker,
            has_office_tabular_or_rtf,
            first_text_rank,
            first_image_rank,
            raw_hdrop_paths,
            maybe_text,
            raw_image,
        ) = unsafe {
            let mut has_hdrop = false;
            let mut aether_marker_id: Option<u64> = None;
            let mut has_legacy_aether_marker = false;
            let mut has_office_tabular_or_rtf = false;
            let mut first_text_rank: Option<usize> = None;
            let mut first_image_rank: Option<usize> = None;
            let mut has_png_fmt = false;
            let mut has_image_png_fmt = false;
            let mut has_dibv5 = false;
            let mut has_dib = false;
            let mut has_jfif = false;
            let mut has_gif = false;
            let mut has_hbitmap = false;

            let mut fmt = 0u32;
            let mut rank = 0usize;
            loop {
                fmt = EnumClipboardFormats(fmt);
                if fmt == 0 {
                    break;
                }
                if fmt == CF_HDROP.0 as u32 {
                    has_hdrop = true;
                } else if self.fmt_aether_remote != 0 && fmt == self.fmt_aether_remote {
                    if let Some(raw) = read_hglobal_bytes(self.fmt_aether_remote, 16) {
                        if raw.len() >= 8 {
                            let mut arr = [0u8; 8];
                            arr.copy_from_slice(&raw[..8]);
                            aether_marker_id = Some(u64::from_le_bytes(arr));
                        } else {
                            has_legacy_aether_marker = true;
                        }
                    } else {
                        has_legacy_aether_marker = true;
                    }
                } else if fmt == CF_UNICODETEXT.0 as u32 {
                    if first_text_rank.is_none() {
                        first_text_rank = Some(rank);
                    }
                } else if (self.fmt_png != 0 && fmt == self.fmt_png)
                    || (self.fmt_image_png != 0 && fmt == self.fmt_image_png)
                    || fmt == CF_DIBV5.0 as u32
                    || fmt == CF_DIB.0 as u32
                    || (self.fmt_jfif != 0 && fmt == self.fmt_jfif)
                    || (self.fmt_gif != 0 && fmt == self.fmt_gif)
                    || fmt == CF_BITMAP.0 as u32
                {
                    if first_image_rank.is_none() {
                        first_image_rank = Some(rank);
                    }
                    if self.fmt_png != 0 && fmt == self.fmt_png {
                        has_png_fmt = true;
                    } else if self.fmt_image_png != 0 && fmt == self.fmt_image_png {
                        has_image_png_fmt = true;
                    } else if fmt == CF_DIBV5.0 as u32 {
                        has_dibv5 = true;
                    } else if fmt == CF_DIB.0 as u32 {
                        has_dib = true;
                    } else if self.fmt_jfif != 0 && fmt == self.fmt_jfif {
                        has_jfif = true;
                    } else if self.fmt_gif != 0 && fmt == self.fmt_gif {
                        has_gif = true;
                    } else if fmt == CF_BITMAP.0 as u32 {
                        has_hbitmap = true;
                    }
                } else if (self.fmt_biff12 != 0 && fmt == self.fmt_biff12)
                    || (self.fmt_biff8 != 0 && fmt == self.fmt_biff8)
                    || (self.fmt_xml_spreadsheet != 0 && fmt == self.fmt_xml_spreadsheet)
                    || (self.fmt_csv != 0 && fmt == self.fmt_csv)
                    || (self.fmt_rtf != 0 && fmt == self.fmt_rtf)
                {
                    has_office_tabular_or_rtf = true;
                }
                rank += 1;
            }

            let is_same_bridge_marker = aether_marker_id == Some(self.bridge_id);
            let is_other_aether_bridge_marker =
                aether_marker_id.is_some_and(|id| id != self.bridge_id);
            if !ignore_self_owner && (is_same_bridge_marker || has_legacy_aether_marker) {
                return WinClipboardRead::OwnedBySelf;
            }

            let raw_hdrop_paths = if allow_files && has_hdrop {
                read_cf_hdrop_paths().unwrap_or_default()
            } else {
                Vec::new()
            };

            let maybe_text = if first_text_rank.is_some() {
                read_cf_unicodetext().filter(|s| !s.is_empty())
            } else {
                None
            };

            let want_image_if_no_files = first_image_rank.is_some()
                && select_clipboard_kind(
                    false,
                    maybe_text.is_some(),
                    true,
                    has_office_tabular_or_rtf,
                    first_image_rank,
                    first_text_rank,
                ) == Some(ClipboardFormatChoice::Image);

            let raw_image = if want_image_if_no_files {
                self.read_best_image_locked(
                    has_png_fmt,
                    has_image_png_fmt,
                    has_dibv5,
                    has_dib,
                    has_jfif,
                    has_gif,
                    has_hbitmap,
                )
            } else {
                None
            };

            (
                is_other_aether_bridge_marker,
                has_office_tabular_or_rtf,
                first_text_rank,
                first_image_rank,
                raw_hdrop_paths,
                maybe_text,
                raw_image,
            )
        };

        // Release the global OS clipboard lock BEFORE any disk metadata, file hashing, PNG
        // compression, or optional per-user filesystem impersonation.
        drop(guard);

        let filter_valid_paths = |paths: &[PathBuf]| -> Vec<PathBuf> {
            paths
                .iter()
                .filter(|p| {
                    std::fs::symlink_metadata(p).is_ok_and(|m| {
                        !m.file_type().is_symlink() && (m.is_file() || m.is_dir())
                    })
                })
                .cloned()
                .collect()
        };

        // Unconditionally impersonate the active interactive user AFTER `CloseClipboard()` when
        // inspecting `CF_HDROP` paths under SYSTEM so OneDrive placeholders, EFS files, nested
        // user-ACL folders, and mapped network drives (`Z:\`) all stat, hash, and preflight cleanly.
        let _imp_guard: Option<ConsoleUserImpersonationGuard> = if !raw_hdrop_paths.is_empty() {
            ConsoleUserImpersonationGuard::try_enter()
        } else {
            None
        };
        let existing_files = filter_valid_paths(&raw_hdrop_paths);

        let choice = select_clipboard_kind(
            !existing_files.is_empty(),
            maybe_text.is_some(),
            raw_image.is_some(),
            has_office_tabular_or_rtf,
            first_image_rank,
            first_text_rank,
        );

        match choice {
            None => WinClipboardRead::Empty,
            Some(ClipboardFormatChoice::Files) => {
                // Stat-only fingerprint: NEVER read file contents on `Ctrl+C`!
                let fp = ClipboardFingerprint::Files(files_metadata_fingerprint(&existing_files));
                let secondary_root = crate::clipboard::secondary_windows_staging_root();
                let secondary_canon = secondary_root
                    .as_deref()
                    .and_then(|p| std::fs::canonicalize(p).ok());
                if !is_other_aether_bridge_marker
                    && existing_files.iter().any(|p| {
                        is_under_staging_root(p, staging_root, canon_staging_root)
                            || secondary_root.as_deref().is_some_and(|sec| {
                                is_under_staging_root(p, sec, secondary_canon.as_deref())
                            })
                    })
                {
                    return WinClipboardRead::Captured(fp, None);
                }
                let item = match preflight_lazy_file_selection(&existing_files) {
                    Ok((0, _)) => None,
                    Ok(_) => Some(ClipboardItem::Files(existing_files)),
                    Err(notice) => Some(ClipboardItem::OversizedNotice(notice)),
                };
                WinClipboardRead::Captured(fp, item)
            }
            Some(ClipboardFormatChoice::Text) => {
                let Some(text) = maybe_text else {
                    return WinClipboardRead::Empty;
                };
                let fp = ClipboardFingerprint::Text(*blake3::hash(text.as_bytes()).as_bytes());
                if text.len() <= MAX_CLIPBOARD_TEXT_BYTES {
                    WinClipboardRead::Captured(fp, Some(ClipboardItem::Text(text)))
                } else {
                    WinClipboardRead::Captured(fp, None)
                }
            }
            Some(ClipboardFormatChoice::Image) => {
                if let Some((w, h, rgba, existing_png)) = raw_image {
                    let fp = ClipboardFingerprint::Image(rgba_fingerprint(w, h, &rgba));
                    let png_res = match existing_png {
                        Some(raw_png) if raw_png.len() <= MAX_CLIPBOARD_IMAGE_PNG_BYTES => {
                            Ok(raw_png)
                        }
                        _ => encode_rgba_to_png(w, h, &rgba),
                    };
                    return match png_res {
                        Ok(png_bytes) => WinClipboardRead::Captured(
                            fp,
                            Some(ClipboardItem::ImagePng {
                                width: w,
                                height: h,
                                png_bytes,
                            }),
                        ),
                        Err(err) => {
                            tracing::warn!("clipboard image PNG encode skipped: {err}");
                            WinClipboardRead::Captured(fp, None)
                        }
                    };
                }
                if let Some(text) = maybe_text {
                    let fp =
                        ClipboardFingerprint::Text(*blake3::hash(text.as_bytes()).as_bytes());
                    if text.len() <= MAX_CLIPBOARD_TEXT_BYTES {
                        return WinClipboardRead::Captured(fp, Some(ClipboardItem::Text(text)));
                    }
                    return WinClipboardRead::Captured(fp, None);
                }
                WinClipboardRead::Empty
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn read_best_image_locked(
        &self,
        has_png_fmt: bool,
        has_image_png_fmt: bool,
        has_dibv5: bool,
        has_dib: bool,
        has_jfif: bool,
        has_gif: bool,
        has_hbitmap: bool,
    ) -> Option<(u32, u32, Vec<u8>, Option<Vec<u8>>)> {
        // 1. Registered "PNG" / "image/png" (exact lossless RGBA fidelity, zero re-encode needed!)
        for (present, fmt) in [
            (has_png_fmt, self.fmt_png),
            (has_image_png_fmt, self.fmt_image_png),
        ] {
            if present && fmt != 0 {
                if let Some(raw_png) = read_hglobal_bytes(fmt, MAX_CLIPBOARD_IMAGE_PNG_BYTES) {
                    if let Ok((w, h, rgba)) = decode_png_to_rgba(&raw_png) {
                        return Some((w, h, rgba, Some(raw_png)));
                    }
                }
            }
        }

        // 2. `CF_DIBV5` (17) and `CF_DIB` (8) via our full-spec pure-Rust DIB parser
        let max_dib_bytes = (MAX_CLIPBOARD_IMAGE_PIXELS as usize).saturating_mul(4) + 65_536;
        for (present, fmt) in [
            (has_dibv5, CF_DIBV5.0 as u32),
            (has_dib, CF_DIB.0 as u32),
        ] {
            if present {
                if let Some(dib_bytes) = read_hglobal_bytes(fmt, max_dib_bytes) {
                    match parse_dib_to_rgba(&dib_bytes) {
                        Ok((w, h, rgba)) => return Some((w, h, rgba, None)),
                        Err(err) => {
                            tracing::debug!("DIB format {fmt} parse fallback: {err}");
                        }
                    }
                }
            }
        }

        // 3. Registered "JFIF" / "GIF" via built-in Windows Imaging Component
        for (present, fmt) in [(has_jfif, self.fmt_jfif), (has_gif, self.fmt_gif)] {
            if present && fmt != 0 {
                if let Some(encoded) = read_hglobal_bytes(fmt, MAX_CLIPBOARD_IMAGE_PNG_BYTES) {
                    if let Ok((w, h, rgba)) = decode_image_bytes_via_wic(&encoded) {
                        return Some((w, h, rgba, None));
                    }
                }
            }
        }

        // 4. `CF_BITMAP` (`HBITMAP`) via GDI `GetDIBits`
        if has_hbitmap {
            if let Ok((w, h, rgba)) = read_hbitmap_to_rgba() {
                return Some((w, h, rgba, None));
            }
        }

        None
    }
}

impl Drop for WinClipboardEngine {
    fn drop(&mut self) {
        self.ole_host.clear_if_owned();
        unsafe {
            self.destroy_owner_hwnd();
        }
    }
}
