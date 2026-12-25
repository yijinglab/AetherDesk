//! Keeps a live Host session out of macOS App Nap, and describes host-wide pressure for stall
//! reports.

#![allow(unexpected_cfgs)] // `objc`'s macros

/// Holds a latency-critical `NSProcessInfo` activity while a Host session is live (no-op off
/// macOS). A menu-bar Host shows no window, which makes it eligible for App Nap: lower priority and
/// throttled timers and I/O with a Viewer connected.
pub(crate) struct LatencyActivity {
    /// Retained activity object; `usize` keeps the session future `Send`.
    #[cfg(target_os = "macos")]
    token: usize,
}

impl LatencyActivity {
    pub(crate) fn begin() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            token: mac::begin_activity(),
        }
    }
}

impl Drop for LatencyActivity {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        mac::end_activity(self.token);
    }
}

/// Thermal state and memory pressure, appended to stall reports. Empty off macOS.
pub(crate) fn pressure_note() -> String {
    #[cfg(target_os = "macos")]
    {
        mac::pressure_note()
    }
    #[cfg(not(target_os = "macos"))]
    {
        String::new()
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use objc::runtime::Object;
    use objc::{class, msg_send, sel, sel_impl};
    use std::ffi::{c_char, c_int, c_void};

    #[link(name = "Foundation", kind = "framework")]
    extern "C" {}

    extern "C" {
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }

    /// `NSActivityUserInitiatedAllowingIdleSystemSleep | NSActivityLatencyCritical`: no App Nap and
    /// precise timers, without changing when the Mac sleeps.
    const ACTIVITY_OPTIONS: u64 = 0x00EF_FFFF | 0xFF_0000_0000;

    pub(super) fn begin_activity() -> usize {
        unsafe {
            let pool: *mut Object = msg_send![class!(NSAutoreleasePool), new];
            let info: *mut Object = msg_send![class!(NSProcessInfo), processInfo];
            let reason: *mut Object = msg_send![
                class!(NSString),
                stringWithUTF8String: b"AetherDesk host session\0".as_ptr() as *const c_char
            ];
            let token: *mut Object =
                msg_send![info, beginActivityWithOptions: ACTIVITY_OPTIONS reason: reason];
            // Messaging nil is a no-op, so a failed begin needs no special case.
            let token: *mut Object = msg_send![token, retain];
            let _: () = msg_send![pool, drain];
            tracing::info!("App Nap held off for this Host session");
            token as usize
        }
    }

    pub(super) fn end_activity(token: usize) {
        let token = token as *mut Object;
        if token.is_null() {
            return;
        }
        unsafe {
            let pool: *mut Object = msg_send![class!(NSAutoreleasePool), new];
            let info: *mut Object = msg_send![class!(NSProcessInfo), processInfo];
            let _: () = msg_send![info, endActivity: token];
            let _: () = msg_send![token, release];
            let _: () = msg_send![pool, drain];
        }
    }

    pub(super) fn pressure_note() -> String {
        let thermal: isize = unsafe {
            let info: *mut Object = msg_send![class!(NSProcessInfo), processInfo];
            msg_send![info, thermalState]
        };
        let thermal = match thermal {
            0 => "nominal",
            1 => "fair",
            2 => "serious",
            3 => "critical",
            _ => "unknown",
        };
        let mut level: c_int = 0;
        let mut len = std::mem::size_of::<c_int>();
        let rc = unsafe {
            sysctlbyname(
                b"kern.memorystatus_vm_pressure_level\0".as_ptr() as *const c_char,
                (&mut level as *mut c_int).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        let memory = match (rc, level) {
            (0, 1) => "normal",
            (0, 2) => "warning",
            (0, 4) => "critical",
            _ => "unknown",
        };
        format!("; thermal={thermal}, memory pressure={memory}")
    }
}
