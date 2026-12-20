//! Program icons and names, loaded on one background thread and cached for the session.
//!
//! The UI thread never calls the shell. [`IconCache::get`] queues a path once and
//! returns at once; the worker thread reads the icon and the version-info
//! description, sends the pixels back and asks for a repaint, and
//! [`IconCache::poll`] turns them into textures on the UI thread.
//!
//! The shell answers `E_PENDING` while another thread is extracting the same icon.
//! The worker retries that a few times before it sends a result, so a passing clash
//! is never cached as "no icon".

use crate::model::path_key;
use eframe::egui::{self, ColorImage, TextureHandle, TextureOptions};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::Duration;
use windows::core::{HRESULT, HSTRING};
use windows::Win32::Foundation::SIZE;
use windows::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC,
};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::Win32::System::Com::{
    CoInitializeEx, CoUninitialize, IBindCtx, COINIT_APARTMENTTHREADED,
};
use windows::Win32::UI::Shell::{
    IShellItemImageFactory, SHCreateItemFromParsingName, SIIGBF_ICONONLY,
};

/// Icon size fetched from the shell, in physical pixels.
pub const ICON_PX: u32 = 32;
/// Icon slot in a list row, in logical pixels.
pub const ICON_SLOT: f32 = 20.0;

/// Bytes in one `ICON_PX`×`ICON_PX` RGBA image.
const ICON_BYTES: usize = (ICON_PX * ICON_PX * 4) as usize;

/// What the worker found for one program file.
pub struct ProgramInfo {
    /// `ICON_PX`×`ICON_PX` premultiplied RGBA, top row first.
    pub rgba: Option<Vec<u8>>,
    /// The file's own name (version-info `FileDescription`), trimmed and non-empty.
    pub description: Option<String>,
}

/// The cached state of one program's icon and name.
pub enum IconState {
    /// Queued or being read on the worker thread.
    Loading,
    /// Read; either part may still be missing.
    Ready {
        texture: Option<TextureHandle>,
        description: Option<String>,
    },
    /// Neither an icon nor a description could be read (missing file, or the worker is gone).
    Failed,
}

/// Reads the icon and description of `path`. Blocks; the caller has initialised COM.
///
/// A missing or unreadable file, including one deleted while loading, gives `None`
/// for both parts.
pub fn load_program_info(path: &Path) -> ProgramInfo {
    if path.is_dir() {
        // Folder entries show the folder's shell icon; they have no version info.
        return ProgramInfo {
            rgba: shell_icon(path),
            description: None,
        };
    }
    if !path.is_file() {
        return ProgramInfo {
            rgba: None,
            description: None,
        };
    }
    ProgramInfo {
        rgba: shell_icon(path),
        description: file_description(path),
    }
}

/// Converts BGRA pixels to RGBA. If every alpha byte is 0 the image has no alpha
/// channel, so all pixels become opaque.
pub fn bgra_to_rgba(bgra: &[u8]) -> Vec<u8> {
    let (pixels, _) = bgra.as_chunks::<4>();
    let no_alpha = pixels.iter().all(|&[_, _, _, a]| a == 0);
    let mut rgba = Vec::with_capacity(pixels.len() * 4);
    for &[b, g, r, a] in pixels {
        rgba.extend_from_slice(&[r, g, b, if no_alpha { 255 } else { a }]);
    }
    rgba
}

/// The version-info `FileDescription` of `path`: in the file's own language from
/// `\VarFileInfo\Translation` first, then US English (`040904B0`). Trimmed; empty
/// gives `None`.
pub fn file_description(path: &Path) -> Option<String> {
    let name = HSTRING::from(path);
    // SAFETY: `name` is a valid NUL-terminated wide string; no handle out-pointer.
    let size = unsafe { GetFileVersionInfoSizeW(&name, None) };
    if size == 0 {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    // SAFETY: `data` is writable for exactly `size` bytes.
    unsafe { GetFileVersionInfoW(&name, None, size, data.as_mut_ptr().cast()) }.ok()?;

    let mut languages = Vec::with_capacity(2);
    if let Some(lang) = translation(&data) {
        languages.push(lang);
    }
    languages.push("040904B0".to_string());
    languages.dedup();
    languages
        .into_iter()
        .find_map(|lang| query_string(&data, &format!(r"\StringFileInfo\{lang}\FileDescription")))
}

/// The first `language+codepage` pair of the version block, as eight hex digits.
fn translation(data: &[u8]) -> Option<String> {
    let bytes = query_value(data, r"\VarFileInfo\Translation", 1)?;
    if bytes.len() < 4 {
        return None;
    }
    let lang = u16::from_le_bytes([bytes[0], bytes[1]]);
    let codepage = u16::from_le_bytes([bytes[2], bytes[3]]);
    Some(format!("{lang:04X}{codepage:04X}"))
}

/// A string value of the version block, trimmed; empty gives `None`.
fn query_string(data: &[u8], sub_block: &str) -> Option<String> {
    // String values report their length in UTF-16 units.
    let bytes = query_value(data, sub_block, 2)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    let text = String::from_utf16_lossy(&units);
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// The bytes of a version-block value, checked to lie inside `data`. `unit` is the
/// size in bytes of the length `VerQueryValueW` reports (1 for binary values, 2 for
/// strings).
fn query_value<'a>(data: &'a [u8], sub_block: &str, unit: usize) -> Option<&'a [u8]> {
    let sub_block = HSTRING::from(sub_block);
    let mut ptr: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut len: u32 = 0;
    // SAFETY: `data` is a version block filled by `GetFileVersionInfoW`; the out
    // pointers are valid locals.
    let found = unsafe { VerQueryValueW(data.as_ptr().cast(), &sub_block, &mut ptr, &mut len) };
    if !found.as_bool() || ptr.is_null() {
        return None;
    }
    // The returned pointer points into `data`; refuse anything that does not, so a
    // malformed resource cannot make us read outside the buffer.
    let start = (ptr as usize).checked_sub(data.as_ptr() as usize)?;
    let end = start.checked_add((len as usize).checked_mul(unit)?)?;
    data.get(start..end)
}

/// `GetImage` returns this while another thread is extracting the same icon. It is
/// transient: asking again a moment later succeeds. (Defined here because the windows
/// crate only exports it from the URL-moniker module.)
const E_PENDING: HRESULT = HRESULT(0x8000_000A_u32 as i32);
/// Attempts at `GetImage` while it reports `E_PENDING`, and the wait between them. Only
/// the loader thread waits; the UI keeps showing an empty slot meanwhile.
const PENDING_ATTEMPTS: u32 = 5;
const PENDING_DELAY: Duration = Duration::from_millis(30);

/// Calls `attempt` until it gives anything but `E_PENDING`, at most `attempts` times,
/// sleeping `delay` between calls. Returns the last result.
fn retry_while_pending<T>(
    attempts: u32,
    delay: Duration,
    mut attempt: impl FnMut() -> windows::core::Result<T>,
) -> windows::core::Result<T> {
    let mut left = attempts.max(1);
    loop {
        let result = attempt();
        left -= 1;
        match result {
            Err(e) if e.code() == E_PENDING && left > 0 => std::thread::sleep(delay),
            other => return other,
        }
    }
}

/// The shell's icon for `path` at `ICON_PX`, as premultiplied RGBA. Retries while the
/// shell reports the icon as still being extracted by another thread.
fn shell_icon(path: &Path) -> Option<Vec<u8>> {
    let name = HSTRING::from(path);
    let size = SIZE {
        cx: ICON_PX as i32,
        cy: ICON_PX as i32,
    };
    let result = retry_while_pending(PENDING_ATTEMPTS, PENDING_DELAY, || {
        // SAFETY: `name` is a valid wide string; no bind context.
        let factory: IShellItemImageFactory =
            unsafe { SHCreateItemFromParsingName(&name, None::<&IBindCtx>) }?;
        // SAFETY: `factory` is a live COM object; we own the returned bitmap.
        unsafe { factory.GetImage(size, SIIGBF_ICONONLY) }.map(OwnedBitmap)
    });
    let bitmap = match result {
        Ok(bitmap) => bitmap,
        Err(e) => {
            if e.code() == E_PENDING {
                log::debug!(
                    "icon of {} still pending after {PENDING_ATTEMPTS} attempts",
                    path.display()
                );
            }
            return None;
        }
    };
    let bgra = bitmap.bgra()?;
    Some(bgra_to_rgba(&bgra))
}

/// An `HBITMAP` we own, deleted on drop.
struct OwnedBitmap(HBITMAP);

impl OwnedBitmap {
    /// The pixels as top-down 32 bpp BGRA, if the bitmap is exactly `ICON_PX` square.
    fn bgra(&self) -> Option<Vec<u8>> {
        let mut info = BITMAP::default();
        // SAFETY: `info` is a writable `BITMAP` of the size passed.
        let written = unsafe {
            GetObjectW(
                self.0.into(),
                size_of::<BITMAP>() as i32,
                Some((&mut info as *mut BITMAP).cast()),
            )
        };
        if written == 0 || info.bmWidth != ICON_PX as i32 || info.bmHeight.unsigned_abs() != ICON_PX
        {
            return None;
        }

        let dc = ScreenDc::get()?;
        let mut header = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: ICON_PX as i32,
                // Negative height: top-down rows, so the image is not flipped.
                biHeight: -(ICON_PX as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut pixels = vec![0u8; ICON_BYTES];
        // SAFETY: `pixels` holds `ICON_PX` rows of `ICON_PX` 32 bpp pixels, matching
        // `header`; the bitmap is not selected into any DC.
        let lines = unsafe {
            GetDIBits(
                dc.0,
                self.0,
                0,
                ICON_PX,
                Some(pixels.as_mut_ptr().cast()),
                &mut header,
                DIB_RGB_COLORS,
            )
        };
        (lines == ICON_PX as i32).then_some(pixels)
    }
}

impl Drop for OwnedBitmap {
    fn drop(&mut self) {
        // SAFETY: we own this bitmap and it is not selected into a DC.
        unsafe {
            let _ = DeleteObject(self.0.into());
        }
    }
}

/// The screen DC, released on drop.
struct ScreenDc(HDC);

impl ScreenDc {
    fn get() -> Option<Self> {
        // SAFETY: no window; the DC is released in `Drop`.
        let dc = unsafe { GetDC(None) };
        (!dc.is_invalid()).then_some(Self(dc))
    }
}

impl Drop for ScreenDc {
    fn drop(&mut self) {
        // SAFETY: balances the `GetDC(None)` on this DC.
        unsafe {
            ReleaseDC(None, self.0);
        }
    }
}

/// COM for the current thread, apartment-threaded, undone on drop if we did it.
/// Failure (for example a thread already in the multithreaded apartment) is not
/// an error: shell calls then fail on their own and give no icon.
struct Apartment {
    initialized: bool,
}

impl Apartment {
    fn enter() -> Self {
        // SAFETY: no reserved pointer; balanced by `CoUninitialize` in `Drop`.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        // S_OK and S_FALSE (already initialised) both must be balanced.
        Self {
            initialized: hr.is_ok(),
        }
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: balances the successful `CoInitializeEx` on this same thread
            // (`Apartment` never leaves the thread that made it).
            unsafe { CoUninitialize() };
        }
    }
}

/// Marks `path` as loading unless it is already known. Returns whether it must be
/// queued. Keyed by the full path, case-insensitively.
fn queue_once(entries: &mut HashMap<String, IconState>, path: &Path) -> bool {
    let key = path_key(path);
    if entries.contains_key(&key) {
        return false;
    }
    entries.insert(key, IconState::Loading);
    true
}

/// Icons and names of program files, keyed by `path_key` and kept for the session.
pub struct IconCache {
    ctx: egui::Context,
    entries: HashMap<String, IconState>,
    requests: Sender<(String, PathBuf)>,
    results: Receiver<(String, ProgramInfo)>,
    /// Set once the worker has exited, after its pending rows were marked Failed.
    worker_gone: bool,
}

impl IconCache {
    /// Starts the one worker thread. It exits when the cache is dropped.
    pub fn new(ctx: &egui::Context) -> Self {
        let (requests, request_rx) = mpsc::channel::<(String, PathBuf)>();
        let (result_tx, results) = mpsc::channel();
        let worker_ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("icon-loader".into())
            .spawn(move || {
                let _com = Apartment::enter();
                // Ends when the cache (the only sender) is dropped.
                while let Ok((key, path)) = request_rx.recv() {
                    let info = load_program_info(&path);
                    if result_tx.send((key, info)).is_err() {
                        break; // the cache is gone
                    }
                    worker_ctx.request_repaint();
                }
            });
        if let Err(e) = spawned {
            // `request_rx` was dropped with the closure, so every `get` reports Failed.
            log::warn!("could not start the icon loader: {e}");
        }
        Self {
            ctx: ctx.clone(),
            entries: HashMap::new(),
            requests,
            results,
            worker_gone: false,
        }
    }

    /// Turns finished results into textures. Call once per frame, on the UI thread.
    pub fn poll(&mut self) {
        loop {
            let (key, info) = match self.results.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    // The worker is gone; what it had queued will never arrive.
                    if !self.worker_gone {
                        self.worker_gone = true;
                        for state in self.entries.values_mut() {
                            if matches!(state, IconState::Loading) {
                                *state = IconState::Failed;
                            }
                        }
                    }
                    break;
                }
            };
            let texture = info
                .rgba
                .filter(|rgba| rgba.len() == ICON_BYTES)
                .map(|rgba| {
                    let side = ICON_PX as usize;
                    let image = ColorImage::from_rgba_premultiplied([side, side], &rgba);
                    self.ctx
                        .load_texture(format!("icon:{key}"), image, TextureOptions::LINEAR)
                });
            let state = if texture.is_none() && info.description.is_none() {
                IconState::Failed
            } else {
                IconState::Ready {
                    texture,
                    description: info.description,
                }
            };
            self.entries.insert(key, state);
        }
    }

    /// The icon and name of `path`, queuing it on first sight. Never blocks, and
    /// borrows the cached state instead of cloning it (a clone of a texture handle
    /// takes locks, and this runs for every visible row on every frame).
    pub fn get(&mut self, path: &Path) -> &IconState {
        let key = path_key(path);
        if queue_once(&mut self.entries, path)
            && self
                .requests
                .send((key.clone(), path.to_path_buf()))
                .is_err()
        {
            // The worker is gone; do not leave the row loading forever.
            self.entries.insert(key.clone(), IconState::Failed);
        }
        self.entries.entry(key).or_insert(IconState::Failed)
    }

    /// The description of `path` if it has already loaded. Never queues anything.
    pub fn description(&self, path: &Path) -> Option<&str> {
        match self.entries.get(&path_key(path)) {
            Some(IconState::Ready { description, .. }) => description.as_deref(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgra_to_rgba_swaps_channels() {
        let bgra = [1, 2, 3, 200, 10, 20, 30, 0];
        assert_eq!(bgra_to_rgba(&bgra), vec![3, 2, 1, 200, 30, 20, 10, 0]);
    }

    #[test]
    fn bgra_without_alpha_becomes_opaque() {
        let bgra = [1, 2, 3, 0, 10, 20, 30, 0];
        assert_eq!(bgra_to_rgba(&bgra), vec![3, 2, 1, 255, 30, 20, 10, 255]);
    }

    #[test]
    fn explorer_has_icon_and_description() {
        let _com = Apartment::enter();
        let info = load_program_info(Path::new(r"C:\Windows\explorer.exe"));
        let rgba = info.rgba.expect("explorer.exe has an icon");
        assert_eq!(rgba.len(), (ICON_PX * ICON_PX * 4) as usize);
        assert!(rgba.as_chunks::<4>().0.iter().any(|px| px[3] > 0));
        let description = info.description.expect("explorer.exe has a description");
        assert!(!description.trim().is_empty());
    }

    #[test]
    fn missing_file_gives_no_icon_and_no_description() {
        let _com = Apartment::enter();
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("not-here.exe");
        let info = load_program_info(&missing);
        assert!(info.rgba.is_none());
        assert!(info.description.is_none());
        assert!(file_description(&missing).is_none());
        assert!(shell_icon(&missing).is_none());
    }

    #[test]
    fn get_borrows_and_queues_once() {
        let ctx = egui::Context::default();
        let mut cache = IconCache::new(&ctx);
        // A path that does not exist, so the real worker this starts never asks the
        // shell for an icon another test is loading at the same time.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Not-Here.exe");
        let same = PathBuf::from(path.to_string_lossy().to_uppercase());
        // No `poll`, so the result is never applied and the row stays Loading.
        assert!(matches!(cache.get(&path), IconState::Loading));
        assert!(matches!(cache.get(&same), IconState::Loading));
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.description(&path), None);
    }

    #[test]
    fn pending_is_retried_until_it_resolves() {
        let mut calls = 0;
        let result = retry_while_pending(5, Duration::ZERO, || {
            calls += 1;
            if calls < 3 {
                Err(E_PENDING.into())
            } else {
                Ok(calls)
            }
        });
        assert_eq!(result.unwrap(), 3);
        assert_eq!(calls, 3);
    }

    #[test]
    fn pending_retries_stop_at_the_limit() {
        let mut calls = 0;
        let result: windows::core::Result<()> = retry_while_pending(5, Duration::ZERO, || {
            calls += 1;
            Err(E_PENDING.into())
        });
        assert_eq!(result.unwrap_err().code(), E_PENDING);
        assert_eq!(calls, 5);
    }

    #[test]
    fn other_errors_are_not_retried() {
        let mut calls = 0;
        let result: windows::core::Result<()> = retry_while_pending(5, Duration::ZERO, || {
            calls += 1;
            Err(windows::Win32::Foundation::E_FAIL.into())
        });
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn concurrent_loads_of_one_icon_all_succeed() {
        // Several threads extracting the same icon at once is what made `GetImage`
        // return E_PENDING; every one of them must still get the icon.
        let threads: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    let _com = Apartment::enter();
                    shell_icon(Path::new(r"C:\Windows\explorer.exe")).map(|rgba| rgba.len())
                })
            })
            .collect();
        for t in threads {
            assert_eq!(t.join().unwrap(), Some(ICON_BYTES));
        }
    }

    #[test]
    fn folder_has_icon_but_no_description() {
        let _com = Apartment::enter();
        let dir = tempfile::tempdir().unwrap();
        let info = load_program_info(dir.path());
        assert!(info.rgba.is_some(), "a folder has a shell icon");
        assert!(info.description.is_none());
    }

    #[test]
    fn icon_cache_keys_by_full_path() {
        let mut entries = HashMap::new();
        let a = PathBuf::from(r"C:\Program Files\EZVIZ\Studio.exe");
        let b = PathBuf::from(r"C:\Tools\Other\Studio.exe");
        assert!(queue_once(&mut entries, &a));
        assert!(queue_once(&mut entries, &b));
        assert!(!queue_once(
            &mut entries,
            Path::new(r"c:\program files\ezviz\STUDIO.EXE")
        ));
        assert!(!queue_once(&mut entries, &a));
        assert_eq!(entries.len(), 2);
        assert!(matches!(
            entries.get(&path_key(&a)),
            Some(IconState::Loading)
        ));
    }
}
