//! Single-instance guard: a named mutex held for the life of the process.

use anyhow::Context;
use windows::core::HSTRING;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
};
use windows::Win32::System::Threading::CreateMutexW;

/// Holds the named mutex; dropping it lets another instance start.
pub struct Guard(HANDLE);

impl Drop for Guard {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateMutexW and is closed exactly once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Takes the named mutex. `Ok(None)` means another instance already holds it.
pub fn acquire(name: &str) -> anyhow::Result<Option<Guard>> {
    let wide = HSTRING::from(name);
    // SAFETY: plain FFI call with a valid NUL-terminated name.
    let handle = match unsafe { CreateMutexW(None, false, &wide) } {
        Ok(h) => h,
        // The mutex exists but we may not open it (e.g. created by another user).
        Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => return Ok(None),
        Err(e) => return Err(e).context("creating the single-instance mutex"),
    };
    // SAFETY: reads the thread's last error right after CreateMutexW.
    let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let guard = Guard(handle);
    Ok(if already { None } else { Some(guard) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_acquire_fails_until_dropped() {
        let name = format!("Local\\EasyBlockTest-{}", std::process::id());
        let first = acquire(&name).unwrap();
        assert!(first.is_some());
        assert!(acquire(&name).unwrap().is_none());
        drop(first);
        assert!(acquire(&name).unwrap().is_some());
    }
}
