//! "Pick running app" support: list the programs currently running.

use std::path::PathBuf;

use crate::model::path_key;
use crate::monitor::connections::ProcessCache;

/// Removes duplicates (by `path_key`) and sorts by file name, then by full path.
pub fn dedupe_and_sort(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<PathBuf> = paths
        .into_iter()
        .filter(|p| seen.insert(path_key(p)))
        .collect();
    out.sort_by_cached_key(|p| {
        (
            p.file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default(),
            path_key(p),
        )
    });
    out
}

/// Executable paths of running processes (those we are allowed to inspect), deduplicated.
pub fn list_running_programs() -> Vec<PathBuf> {
    let mut pids = vec![0u32; 4096];
    let mut needed = 0u32;
    // SAFETY: the buffer is valid for `cb` bytes and `needed` is a valid out pointer.
    let ok = unsafe {
        windows::Win32::System::ProcessStatus::EnumProcesses(
            pids.as_mut_ptr(),
            (pids.len() * std::mem::size_of::<u32>()) as u32,
            &mut needed,
        )
    };
    if ok.is_err() {
        return Vec::new();
    }
    let count = (needed as usize / std::mem::size_of::<u32>()).min(pids.len());
    let mut cache = ProcessCache::new();
    let paths = pids[..count]
        .iter()
        .filter(|&&pid| pid != 0)
        .filter_map(|&pid| cache.path_for(pid))
        .collect();
    dedupe_and_sort(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupes_case_insensitively_and_sorts_by_file_name() {
        let input = vec![
            PathBuf::from(r"C:\Z\zebra.exe"),
            PathBuf::from(r"C:\A\Beta.exe"),
            PathBuf::from(r"c:\a\beta.EXE"),
            PathBuf::from(r"C:\B\alpha.exe"),
        ];
        let out = dedupe_and_sort(input);
        assert_eq!(
            out,
            vec![
                PathBuf::from(r"C:\B\alpha.exe"),
                PathBuf::from(r"C:\A\Beta.exe"),
                PathBuf::from(r"C:\Z\zebra.exe"),
            ]
        );
    }

    #[test]
    fn same_name_different_dirs_both_kept_in_path_order() {
        let out = dedupe_and_sort(vec![
            PathBuf::from(r"C:\two\app.exe"),
            PathBuf::from(r"C:\one\app.exe"),
        ]);
        assert_eq!(out[0], PathBuf::from(r"C:\one\app.exe"));
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn empty_input() {
        assert!(dedupe_and_sort(Vec::new()).is_empty());
    }
}
