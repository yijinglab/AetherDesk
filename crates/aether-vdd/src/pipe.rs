//! Named Pipe client for `VirtualDrivers/Virtual-Display-Driver` (`MttVDD`).
//!
//! Upstream server (`MttVDD/Driver.cpp`):
//! - Pipe name: `\\.\pipe\MTTVirtualDisplayPipe`
//! - Mode: `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT`
//! - Wire format: UTF-16LE `wchar_t` command string (e.g. `PING`, `SETDISPLAYCOUNT 1`,
//!   `RELOAD_DRIVER`, `SETGPU "NVIDIA GeForce RTX 4090"`).

use crate::VddError;

/// Exact Named Pipe path exposed by `MttVDD/Driver.cpp`.
pub const VDD_PIPE_NAME: &str = r"\\.\pipe\MTTVirtualDisplayPipe";

/// Commands understood by `MttVDD/Driver.cpp::HandleClient`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeCommand {
    Ping,
    ReloadDriver,
    SetDisplayCount(u32),
    SetGpu(String),
    GetSettings,
}

impl PipeCommand {
    /// Formats the command exactly as matched by `wcsncmp` in `MttVDD/Driver.cpp`.
    pub fn to_wire_string(&self) -> String {
        match self {
            Self::Ping => "PING".to_string(),
            Self::ReloadDriver => "RELOAD_DRIVER".to_string(),
            Self::SetDisplayCount(n) => format!("SETDISPLAYCOUNT {n}"),
            // Upstream `SETGPU` strips the first and last characters (`substr(1, size - 2)`),
            // so the GPU friendly name MUST be enclosed in double quotes.
            Self::SetGpu(name) => format!("SETGPU \"{name}\""),
            Self::GetSettings => "GETSETTINGS".to_string(),
        }
    }

    /// Encodes the command as UTF-16LE bytes (without trailing NUL, matching `Driver.cpp` which
    /// NUL-terminates `buffer[bytesRead / sizeof(wchar_t)] = L'\0'`).
    pub fn encode_utf16le(&self) -> Vec<u8> {
        let wire = self.to_wire_string();
        let mut bytes = Vec::with_capacity(wire.len() * 2);
        for unit in wire.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }
}

/// Sends a command to `\\.\pipe\MTTVirtualDisplayPipe` and optionally reads a short reply.
#[cfg(target_os = "windows")]
pub fn send_command(cmd: &PipeCommand, read_reply: bool) -> Result<String, VddError> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE,
        OPEN_EXISTING,
    };
    use windows::Win32::System::Pipes::WaitNamedPipeW;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    let wide_pipe: Vec<u16> = VDD_PIPE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let _ = WaitNamedPipeW(PCWSTR(wide_pipe.as_ptr()), 1500);

        let handle = CreateFileW(
            PCWSTR(wide_pipe.as_ptr()),
            (GENERIC_READ | GENERIC_WRITE).0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
        .map_err(|e| VddError::PipeUnavailable(format!("{VDD_PIPE_NAME}: {e}")))?;
        let _guard = HandleGuard(handle);

        let payload = cmd.encode_utf16le();
        let mut written = 0u32;
        WriteFile(handle, Some(&payload), Some(&mut written), None)
            .map_err(|e| VddError::PipeIo(format!("WriteFile({}): {e}", cmd.to_wire_string())))?;

        if !read_reply {
            return Ok(String::new());
        }

        let mut buf = [0u8; 512];
        let mut read = 0u32;
        match ReadFile(handle, Some(&mut buf), Some(&mut read), None) {
            Ok(()) if read > 0 => {
                let slice = &buf[..read as usize];
                Ok(String::from_utf8_lossy(slice)
                    .trim_end_matches('\0')
                    .trim()
                    .to_string())
            }
            Ok(()) => Ok(String::new()),
            Err(e) => Err(VddError::PipeIo(format!(
                "ReadFile({}): {e}",
                cmd.to_wire_string()
            ))),
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn send_command(_cmd: &PipeCommand, _read_reply: bool) -> Result<String, VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_strings_match_upstream_driver_cpp() {
        assert_eq!(PipeCommand::Ping.to_wire_string(), "PING");
        assert_eq!(PipeCommand::ReloadDriver.to_wire_string(), "RELOAD_DRIVER");
        assert_eq!(
            PipeCommand::SetDisplayCount(1).to_wire_string(),
            "SETDISPLAYCOUNT 1"
        );
        assert_eq!(
            PipeCommand::SetGpu("NVIDIA RTX 4090".into()).to_wire_string(),
            "SETGPU \"NVIDIA RTX 4090\""
        );
    }

    #[test]
    fn utf16le_encoding_has_expected_bytes() {
        let bytes = PipeCommand::Ping.encode_utf16le();
        assert_eq!(bytes, vec![b'P', 0, b'I', 0, b'N', 0, b'G', 0]);
    }
}
