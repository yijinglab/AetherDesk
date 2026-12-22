//! Native macOS 12.3+ virtual display creation, resolution/HiDPI switching, and clean unplugging
//! via CoreGraphics `CGVirtualDisplay` (the same mechanism used by BetterDisplay, DeskPad, and
//! Chromium on both Intel `x86_64` and Apple Silicon `aarch64` Macs — zero kernel extensions).

#![allow(non_camel_case_types, non_snake_case, dead_code, unexpected_cfgs)]

use crate::display::{DisplayEntry, DisplayOwner, VddDisplayInfo};
use crate::{VddError, VddResolution};
use block::{ConcreteBlock, RcBlock};
use objc::runtime::{Class, Object, BOOL, YES};
use objc::{class, msg_send, sel, sel_impl};
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CString};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

type CGDirectDisplayID = u32;
type CGDisplayConfigRef = *mut c_void;
type CGDisplayModeRef = *mut c_void;
type CGError = i32;
type DispatchQueueRef = *mut c_void;

const K_CG_CONFIGURE_FOR_SESSION: u32 = 1;
const K_CG_NULL_DIRECT_DISPLAY: CGDirectDisplayID = 0;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

unsafe impl objc::Encode for CGPoint {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{CGPoint=dd}") }
    }
}

unsafe impl objc::Encode for CGSize {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{CGSize=dd}") }
    }
}

unsafe impl objc::Encode for CGRect {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{CGRect={CGPoint=dd}{CGSize=dd}}") }
    }
}

#[link(name = "Foundation", kind = "framework")]
extern "C" {}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGMainDisplayID() -> CGDirectDisplayID;
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut CGDirectDisplayID,
        display_count: *mut u32,
    ) -> CGError;
    fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
    fn CGDisplayPixelsWide(display: CGDirectDisplayID) -> usize;
    fn CGDisplayPixelsHigh(display: CGDirectDisplayID) -> usize;
    fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> CGDisplayModeRef;
    fn CGDisplayModeGetPixelWidth(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetRefreshRate(mode: CGDisplayModeRef) -> f64;
    fn CGDisplayModeRelease(mode: CGDisplayModeRef);
    fn CGBeginDisplayConfiguration(config: *mut CGDisplayConfigRef) -> CGError;
    fn CGConfigureDisplayOrigin(
        config: CGDisplayConfigRef,
        display: CGDirectDisplayID,
        x: i32,
        y: i32,
    ) -> CGError;
    fn CGConfigureDisplayMirrorOfDisplay(
        config: CGDisplayConfigRef,
        display: CGDirectDisplayID,
        master: CGDirectDisplayID,
    ) -> CGError;
    fn CGCompleteDisplayConfiguration(config: CGDisplayConfigRef, option: u32) -> CGError;
    fn CGCancelDisplayConfiguration(config: CGDisplayConfigRef) -> CGError;
}

#[link(name = "System")]
extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> DispatchQueueRef;
    fn dispatch_release(obj: DispatchQueueRef);
}

struct ManagedVirtualDisplay {
    display_obj: *mut Object,
    queue: DispatchQueueRef,
    _term_block: RcBlock<(*mut Object, *mut Object), ()>,
    display_id: CGDirectDisplayID,
    mode: VddResolution,
    dpi_percent: u32,
    max_pixels: (u32, u32),
}

// SAFETY: `ManagedVirtualDisplay` is strictly accessed under the global `ACTIVE_VIRTUAL_DISPLAYS`
// mutex; Objective-C `CGVirtualDisplay` and GCD dispatch queues are thread-safe to retain/release.
unsafe impl Send for ManagedVirtualDisplay {}

impl Drop for ManagedVirtualDisplay {
    fn drop(&mut self) {
        unsafe {
            if !self.display_obj.is_null() {
                let _: () = msg_send![self.display_obj, release];
                self.display_obj = ptr::null_mut();
            }
            if !self.queue.is_null() {
                dispatch_release(self.queue);
                self.queue = ptr::null_mut();
            }
        }
    }
}

static SERIAL_COUNTER: AtomicU32 = AtomicU32::new(1);

fn active_virtual_displays() -> &'static Mutex<HashMap<String, ManagedVirtualDisplay>> {
    static MAP: OnceLock<Mutex<HashMap<String, ManagedVirtualDisplay>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn supports_virtual_display() -> bool {
    Class::get("CGVirtualDisplay").is_some()
        && Class::get("CGVirtualDisplayDescriptor").is_some()
        && Class::get("CGVirtualDisplaySettings").is_some()
        && Class::get("CGVirtualDisplayMode").is_some()
}

fn owned_display_ids() -> Vec<u32> {
    active_virtual_displays()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .map(|v| v.display_id)
        .collect()
}

pub fn list_macos_displays() -> Vec<DisplayEntry> {
    let owned_ids = owned_display_ids();
    unsafe {
        let mut ids = [0u32; 16];
        let mut count: u32 = 0;
        let rc = CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count);
        let main_id = CGMainDisplayID();
        if rc != 0 || count == 0 {
            if main_id != 0 {
                ids[0] = main_id;
                count = 1;
            } else {
                return Vec::new();
            }
        }
        let mut entries = Vec::with_capacity(count as usize);
        for &id in &ids[..count as usize] {
            let bounds = CGDisplayBounds(id);
            let mode = CGDisplayCopyDisplayMode(id);
            let (pw, ph, hz) = if !mode.is_null() {
                let w = CGDisplayModeGetPixelWidth(mode) as u32;
                let h = CGDisplayModeGetPixelHeight(mode) as u32;
                let r = CGDisplayModeGetRefreshRate(mode);
                CGDisplayModeRelease(mode);
                let hz = if r >= 24.0 && r <= 240.0 {
                    r.round() as u32
                } else {
                    60
                };
                (w, h, hz)
            } else {
                (
                    CGDisplayPixelsWide(id) as u32,
                    CGDisplayPixelsHigh(id) as u32,
                    60,
                )
            };
            let pixel_w = pw.max(bounds.size.width.round().max(640.0) as u32) & !1;
            let pixel_h = ph.max(bounds.size.height.round().max(480.0) as u32) & !1;
            let is_owned = owned_ids.contains(&id);
            entries.push(DisplayEntry {
                device_name: format!("DISPLAY-{id}"),
                device_string: if is_owned {
                    "macOS Virtual Display".into()
                } else {
                    "macOS Display".into()
                },
                adapter_device_id: if is_owned {
                    "macos-cgvirtualdisplay".into()
                } else {
                    "macos-coregraphics".into()
                },
                owner: if is_owned {
                    DisplayOwner::Mtt
                } else {
                    DisplayOwner::Physical
                },
                attached: true,
                is_primary: id == main_id,
                has_monitor: true,
                width: pixel_w,
                height: pixel_h,
                refresh_hz: hz,
            });
        }
        // Keep physical/primary displays ahead of dynamically created virtual displays so Screen 1
        // stays index 0.
        entries.sort_by(|a, b| {
            let av = a.owner == DisplayOwner::Mtt;
            let bv = b.owner == DisplayOwner::Mtt;
            av.cmp(&bv)
                .then_with(|| b.is_primary.cmp(&a.is_primary))
                .then_with(|| a.device_name.cmp(&b.device_name))
        });
        entries
    }
}

/// Plans clean `CGVirtualDisplayMode` entries for `CGVirtualDisplaySettings`:
/// - When `hi_dpi` is active (`dpi_percent >= 150` and target `>= 1920x1080`), emits ONLY logical
///   point modes whose `2x` backing store fits within `max_pixels` so macOS WindowServer reliably
///   synthesizes crisp 2x Retina modes (e.g. `1280x800` -> `2560x1600`, `1920x1080` -> `3840x2160`)
///   without colliding with out-of-range 1x entries.
/// - When `hi_dpi` is off, emits 1x physical modes within `max_pixels`.
fn plan_virtual_display_modes(
    mode: VddResolution,
    dpi_percent: u32,
    max_pixels: (u32, u32),
) -> (bool, Vec<(u32, u32, f64)>) {
    let hi_dpi = dpi_percent >= 150 && mode.width >= 1920 && mode.height >= 1080;
    let hz = f64::from(mode.refresh_hz.clamp(24, 120));
    let mut out: Vec<(u32, u32, f64)> = Vec::new();
    let mut push_unique = |w: u32, h: u32, r: f64| {
        let ew = w.max(640) & !1;
        let eh = h.max(480) & !1;
        let fits = if hi_dpi {
            ew.saturating_mul(2) <= max_pixels.0 && eh.saturating_mul(2) <= max_pixels.1
        } else {
            ew <= max_pixels.0 && eh <= max_pixels.1
        };
        if fits && !out.iter().any(|&(ow, oh, _)| ow == ew && oh == eh) {
            out.push((ew, eh, r));
        }
    };

    if hi_dpi {
        let log_w = (mode.width / 2).max(640) & !1;
        let log_h = (mode.height / 2).max(480) & !1;
        push_unique(log_w, log_h, hz);
        for &(lw, lh) in &[(1920u32, 1080u32), (1440, 900), (1280, 800), (1280, 720)] {
            push_unique(lw, lh, 60.0);
        }
    } else {
        push_unique(mode.width, mode.height, hz);
        for &(cw, ch) in &[
            (3840u32, 2160u32),
            (2560, 1600),
            (2560, 1440),
            (1920, 1080),
            (1280, 720),
        ] {
            push_unique(cw, ch, 60.0);
        }
    }
    (hi_dpi, out)
}

unsafe fn apply_settings_to_virtual_display(
    display_obj: *mut Object,
    mode: VddResolution,
    dpi_percent: u32,
    max_pixels: (u32, u32),
) -> Result<(), VddError> {
    let settings_cls = Class::get("CGVirtualDisplaySettings")
        .ok_or_else(|| VddError::DisplayModeFailed("CGVirtualDisplaySettings unavailable".into()))?;
    let mode_cls = Class::get("CGVirtualDisplayMode")
        .ok_or_else(|| VddError::DisplayModeFailed("CGVirtualDisplayMode unavailable".into()))?;

    let (hi_dpi, planned_modes) = plan_virtual_display_modes(mode, dpi_percent, max_pixels);

    let modes_arr: *mut Object = msg_send![class!(NSMutableArray), array];
    if modes_arr.is_null() {
        return Err(VddError::DisplayModeFailed(
            "failed to allocate NSMutableArray for virtual display modes".into(),
        ));
    }

    for (w, h, r) in planned_modes {
        let m_alloc: *mut Object = msg_send![mode_cls, alloc];
        let m: *mut Object = msg_send![m_alloc, initWithWidth: w height: h refreshRate: r];
        if !m.is_null() {
            let _: () = msg_send![modes_arr, addObject: m];
            let _: () = msg_send![m, release];
        }
    }

    let s_alloc: *mut Object = msg_send![settings_cls, alloc];
    let settings: *mut Object = msg_send![s_alloc, init];
    if settings.is_null() {
        return Err(VddError::DisplayModeFailed(
            "CGVirtualDisplaySettings init failed".into(),
        ));
    }
    let hi_dpi_val: u32 = if hi_dpi { 1 } else { 0 };
    let _: () = msg_send![settings, setHiDPI: hi_dpi_val];
    let _: () = msg_send![settings, setModes: modes_arr];
    let ok: BOOL = msg_send![display_obj, applySettings: settings];
    let _: () = msg_send![settings, release];
    if ok != YES {
        return Err(VddError::DisplayModeFailed(format!(
            "CGVirtualDisplay applySettings({mode}, hiDPI={hi_dpi_val}) returned NO"
        )));
    }
    Ok(())
}

unsafe fn position_virtual_display_right_of_existing(new_id: CGDirectDisplayID) {
    let mut ids = [0u32; 16];
    let mut count: u32 = 0;
    if CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count) != 0 || count < 2 {
        return;
    }
    let mut max_right = 0i32;
    for &id in &ids[..count as usize] {
        if id == new_id {
            continue;
        }
        let b = CGDisplayBounds(id);
        let right = (b.origin.x + b.size.width).round() as i32;
        if right > max_right {
            max_right = right;
        }
    }
    let mut cfg: CGDisplayConfigRef = ptr::null_mut();
    if CGBeginDisplayConfiguration(&mut cfg) == 0 && !cfg.is_null() {
        let _ = CGConfigureDisplayMirrorOfDisplay(cfg, new_id, K_CG_NULL_DIRECT_DISPLAY);
        let _ = CGConfigureDisplayOrigin(cfg, new_id, max_right, 0);
        if CGCompleteDisplayConfiguration(cfg, K_CG_CONFIGURE_FOR_SESSION) != 0 {
            let _ = CGCancelDisplayConfiguration(cfg);
        }
    }
}

pub fn create_virtual_display(mode: VddResolution) -> Result<VddDisplayInfo, VddError> {
    if !supports_virtual_display() {
        return Err(VddError::DisplayModeFailed(
            "当前 macOS 版本不支持 CoreGraphics CGVirtualDisplay 虚拟屏接口".into(),
        ));
    }
    unsafe {
        let desc_cls = Class::get("CGVirtualDisplayDescriptor").unwrap();
        let vd_cls = Class::get("CGVirtualDisplay").unwrap();

        let desc_alloc: *mut Object = msg_send![desc_cls, alloc];
        let desc: *mut Object = msg_send![desc_alloc, init];
        if desc.is_null() {
            return Err(VddError::DisplayModeFailed(
                "CGVirtualDisplayDescriptor init failed".into(),
            ));
        }

        let serial = SERIAL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let title_c = CString::new(format!("AetherDesk Virtual {serial}")).unwrap();
        let ns_name: *mut Object =
            msg_send![class!(NSString), stringWithUTF8String: title_c.as_ptr()];
        let _: () = msg_send![desc, setName: ns_name];
        let max_w = mode.width.max(4096);
        let max_h = mode.height.max(2560);
        let _: () = msg_send![desc, setMaxPixelsWide: max_w];
        let _: () = msg_send![desc, setMaxPixelsHigh: max_h];
        let phys_w = 597.0_f64;
        let phys_h = (phys_w * (mode.height as f64) / (mode.width.max(1) as f64)).clamp(150.0, 900.0);
        let _: () = msg_send![
            desc,
            setSizeInMillimeters: CGSize {
                width: phys_w,
                height: phys_h
            }
        ];
        let _: () = msg_send![desc, setVendorID: 0x1E6Du32];
        let _: () = msg_send![desc, setProductID: 0xA37Du32];
        let _: () = msg_send![desc, setSerialNum: serial];

        let has_red: BOOL = msg_send![desc, respondsToSelector: sel!(setRedPrimary:)];
        if has_red == YES {
            let _: () = msg_send![desc, setRedPrimary: CGPoint { x: 0.6400, y: 0.3300 }];
            let _: () = msg_send![desc, setGreenPrimary: CGPoint { x: 0.3000, y: 0.6000 }];
            let _: () = msg_send![desc, setBluePrimary: CGPoint { x: 0.1500, y: 0.0600 }];
            let _: () = msg_send![desc, setWhitePoint: CGPoint { x: 0.3127, y: 0.3290 }];
        }

        let q_label = CString::new(format!("com.yijinglab.aetherdesk.vdd.{serial}")).unwrap();
        let queue = dispatch_queue_create(q_label.as_ptr(), ptr::null());
        let has_queue: BOOL = msg_send![desc, respondsToSelector: sel!(setQueue:)];
        if has_queue == YES {
            let _: () = msg_send![desc, setQueue: queue];
        } else {
            let has_dq: BOOL = msg_send![desc, respondsToSelector: sel!(setDispatchQueue:)];
            if has_dq == YES {
                let _: () = msg_send![desc, setDispatchQueue: queue];
            }
        }

        let term_block = ConcreteBlock::new(|_d: *mut Object, _err: *mut Object| {}).copy();
        let has_term: BOOL = msg_send![desc, respondsToSelector: sel!(setTerminationHandler:)];
        if has_term == YES {
            let _: () = msg_send![desc, setTerminationHandler: &*term_block];
        }

        let vd_alloc: *mut Object = msg_send![vd_cls, alloc];
        let display_obj: *mut Object = msg_send![vd_alloc, initWithDescriptor: desc];
        let _: () = msg_send![desc, release];
        if display_obj.is_null() {
            if !queue.is_null() {
                dispatch_release(queue);
            }
            return Err(VddError::DisplayModeFailed(
                "CGVirtualDisplay initWithDescriptor returned null".into(),
            ));
        }

        // Enable true 2x Retina HiDPI by default for 2K / 2560x1600 / 4K virtual screens.
        let init_dpi = if mode.width >= 2560 && mode.height >= 1440 {
            200
        } else {
            100
        };
        if let Err(err) =
            apply_settings_to_virtual_display(display_obj, mode, init_dpi, (max_w, max_h))
        {
            let _: () = msg_send![display_obj, release];
            if !queue.is_null() {
                dispatch_release(queue);
            }
            return Err(err);
        }

        let display_id: u32 = msg_send![display_obj, displayID];
        if display_id == 0 {
            let _: () = msg_send![display_obj, release];
            if !queue.is_null() {
                dispatch_release(queue);
            }
            return Err(VddError::DisplayModeFailed(
                "CGVirtualDisplay assigned invalid displayID=0".into(),
            ));
        }

        let dev_name = format!("DISPLAY-{display_id}");
        active_virtual_displays()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                dev_name.clone(),
                ManagedVirtualDisplay {
                    display_obj,
                    queue,
                    _term_block: term_block,
                    display_id,
                    mode,
                    dpi_percent: init_dpi,
                    max_pixels: (max_w, max_h),
                },
            );

        // Wait up to 2.0s for WindowServer to publish the newly attached virtual display in
        // `CGGetActiveDisplayList`, then place it cleanly to the right of existing monitors.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut active_seen = false;
        while Instant::now() < deadline {
            let mut ids = [0u32; 16];
            let mut count: u32 = 0;
            if CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count) == 0
                && ids[..count as usize].contains(&display_id)
            {
                active_seen = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        if active_seen {
            position_virtual_display_right_of_existing(display_id);
            std::thread::sleep(Duration::from_millis(120));
        }
        tracing::info!(
            "macOS CGVirtualDisplay active: {dev_name} ({}x{}@{}Hz, hiDPI={}, visible={active_seen})",
            mode.width,
            mode.height,
            mode.refresh_hz,
            init_dpi >= 150
        );

        Ok(VddDisplayInfo {
            device_name: dev_name,
            device_string: "macOS Virtual Display".into(),
            width: mode.width,
            height: mode.height,
            refresh_hz: mode.refresh_hz,
            is_primary: false,
        })
    }
}

pub fn apply_mode(device_name: &str, mode: VddResolution) -> Result<(), VddError> {
    let mut map = active_virtual_displays()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(entry) = map.get_mut(device_name) else {
        return Err(VddError::NoVirtualDisplay);
    };
    unsafe {
        apply_settings_to_virtual_display(
            entry.display_obj,
            mode,
            entry.dpi_percent,
            entry.max_pixels,
        )?;
    }
    entry.mode = mode;
    Ok(())
}

pub fn apply_dpi(device_name: &str, target_percent: u32) -> Result<u32, VddError> {
    let snapped = crate::dpi::snap_dpi_percent(target_percent);
    let mut map = active_virtual_displays()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(entry) = map.get_mut(device_name) else {
        return Err(VddError::NoVirtualDisplay);
    };
    let effective = if snapped >= 150 { 200 } else { 100 };
    unsafe {
        apply_settings_to_virtual_display(
            entry.display_obj,
            entry.mode,
            effective,
            entry.max_pixels,
        )?;
    }
    entry.dpi_percent = effective;
    Ok(effective)
}

pub fn remove_virtual_display(device_name: &str) -> Result<(), VddError> {
    let removed = active_virtual_displays()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(device_name);
    if removed.is_some() {
        tracing::info!("macOS CGVirtualDisplay unplugged: {device_name}");
        drop(removed);
        std::thread::sleep(Duration::from_millis(120));
    }
    Ok(())
}

/// Ensures an attached real physical macOS display (not an AetherDesk `CGVirtualDisplay`) is
/// unmirrored and anchored at `(0, 0)` (`CGMainDisplayID`) so the physical monitor never stays
/// stuck as Extended Screen 2 after waking from monitor-off virtual display mode.
pub fn ensure_physical_display_primary() -> Option<String> {
    let owned_ids = owned_display_ids();
    unsafe {
        let mut ids = [0u32; 16];
        let mut count: u32 = 0;
        if CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count) != 0 || count == 0
        {
            return None;
        }
        let main_id = CGMainDisplayID();
        let phys_id = ids[..count as usize]
            .iter()
            .copied()
            .find(|id| !owned_ids.contains(id) && *id == main_id)
            .or_else(|| {
                ids[..count as usize]
                    .iter()
                    .copied()
                    .find(|id| !owned_ids.contains(id))
            })?;
        if phys_id != main_id {
            let mut cfg: CGDisplayConfigRef = ptr::null_mut();
            if CGBeginDisplayConfiguration(&mut cfg) == 0 && !cfg.is_null() {
                let _ = CGConfigureDisplayMirrorOfDisplay(cfg, phys_id, K_CG_NULL_DIRECT_DISPLAY);
                let _ = CGConfigureDisplayOrigin(cfg, phys_id, 0, 0);
                if CGCompleteDisplayConfiguration(cfg, K_CG_CONFIGURE_FOR_SESSION) != 0 {
                    let _ = CGCancelDisplayConfiguration(cfg);
                } else {
                    tracing::info!(
                        "macOS promoted physical display DISPLAY-{phys_id} back to main origin (0, 0)"
                    );
                }
            }
        }
        Some(format!("DISPLAY-{phys_id}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_display_retina_hidpi_plans_clean_logical_modes() {
        let mode_2560 = VddResolution::clamped(2560, 1600, 60);
        let (hi, modes) = plan_virtual_display_modes(mode_2560, 200, (4096, 2560));
        assert!(hi);
        // Primary mode must be 1280x800 logical (2x backing = exact 2560x1600 Retina)
        assert_eq!(modes[0], (1280, 800, 60.0));
        // Every HiDPI entry's 2x backing size must fit within max_pixels.
        for &(w, h, _) in &modes {
            assert!(w * 2 <= 4096 && h * 2 <= 2560);
        }

        let mode_4k = VddResolution::clamped(3840, 2160, 60);
        let (hi4k, modes4k) = plan_virtual_display_modes(mode_4k, 200, (4096, 2560));
        assert!(hi4k);
        assert_eq!(modes4k[0], (1920, 1080, 60.0));

        let mode_1080 = VddResolution::clamped(1920, 1080, 60);
        let (hi1080, modes1080) = plan_virtual_display_modes(mode_1080, 100, (4096, 2560));
        assert!(!hi1080);
        assert_eq!(modes1080[0], (1920, 1080, 60.0));
    }
}
