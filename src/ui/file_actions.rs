//! Shared right-click actions: open a file's folder, copy its path, add it to Easy Block.

use std::path::Path;

use eframe::egui;

use crate::app::{push_banner, Banner, BannerKind};
use crate::model::Mode;

/// Hover text for the disabled "Add to Easy Block" item when the app is read-only.
pub const READ_ONLY_HOVER: &str = "Run Easy Block as administrator to make changes.";
/// Hover text for the disabled "Add to Easy Block" item when Easy Block could not start.
pub const UNAVAILABLE_HOVER: &str = "Easy Block could not start, so it cannot make changes.";

/// The order of the modes in the Add submenu (the spec's order, not `Mode::ALL`).
pub const ADD_ORDER: [Mode; 3] = [Mode::HomeOnly, Mode::Blocked, Mode::Allowed];

/// The argument that makes File Explorer open a folder with `path` highlighted.
pub fn explorer_select_arg(path: &Path) -> String {
    format!("/select,\"{}\"", path.display())
}

/// `path` itself if it is a directory, else its nearest ancestor that is one.
/// `is_dir` is the existence check (a stat), passed in so this can be tested.
pub fn nearest_existing_dir(path: &Path, is_dir: impl Fn(&Path) -> bool) -> Option<&Path> {
    path.ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .find(|p| is_dir(p))
}

/// Opens File Explorer at `path`: highlighted in its folder when the file exists, the
/// folder itself when `path` is a directory, or the nearest folder that still exists
/// when `path` is gone. Spawns and returns without waiting.
pub fn open_file_location(path: &Path) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new("explorer.exe");
    if path.is_file() {
        // Rust's own quoting would mangle explorer's `/select,"..."` syntax.
        cmd.raw_arg(explorer_select_arg(path));
    } else {
        let Some(dir) = nearest_existing_dir(path, Path::is_dir) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "neither the file nor any folder above it exists",
            ));
        };
        cmd.arg(dir);
    }
    cmd.spawn().map(|_| ())
}

/// What the "Add to Easy Block" menu item should do.
#[derive(Debug, PartialEq, Eq)]
pub enum AddMenu {
    NoPath,
    /// Easy Block could not start (no `Service`), so nothing can be added.
    Unavailable,
    ReadOnly,
    Already(Mode),
    Available,
}

/// `entry_mode` looks up the mode of the entry covering a path, Allowed included
/// (`Service::entry_mode_for`); `None` when there is no `Service`.
pub fn add_menu_state<F: Fn(&Path) -> Option<Mode>>(
    exe: Option<&Path>,
    entry_mode: Option<F>,
    read_only: bool,
) -> AddMenu {
    let Some(exe) = exe else {
        return AddMenu::NoPath;
    };
    let Some(entry_mode) = entry_mode else {
        return AddMenu::Unavailable;
    };
    if let Some(mode) = entry_mode(exe) {
        return AddMenu::Already(mode);
    }
    if read_only {
        AddMenu::ReadOnly
    } else {
        AddMenu::Available
    }
}

/// The `Open file location` and `Copy path` menu items. Both are disabled without a path.
pub fn path_menu_items(ui: &mut egui::Ui, path: Option<&Path>, banners: &mut Vec<Banner>) {
    if ui
        .add_enabled(path.is_some(), egui::Button::new("Open file location"))
        .clicked()
    {
        if let Some(p) = path {
            if let Err(e) = open_file_location(p) {
                push_banner(
                    banners,
                    BannerKind::Error,
                    format!("Could not open File Explorer: {e}"),
                );
            }
        }
        ui.close();
    }
    if ui
        .add_enabled(path.is_some(), egui::Button::new("Copy path"))
        .clicked()
    {
        if let Some(p) = path {
            ui.ctx().copy_text(p.display().to_string());
        }
        ui.close();
    }
}

/// The `Add to Easy Block` submenu (or its disabled stand-in). Returns the mode picked, if any.
pub fn add_submenu(ui: &mut egui::Ui, state: &AddMenu) -> Option<Mode> {
    match state {
        AddMenu::NoPath => {
            ui.add_enabled(false, egui::Button::new("Add to Easy Block"));
            None
        }
        AddMenu::Unavailable => {
            ui.add_enabled(false, egui::Button::new("Add to Easy Block"))
                .on_disabled_hover_text(UNAVAILABLE_HOVER);
            None
        }
        AddMenu::ReadOnly => {
            ui.add_enabled(false, egui::Button::new("Add to Easy Block"))
                .on_disabled_hover_text(READ_ONLY_HOVER);
            None
        }
        AddMenu::Already(mode) => {
            ui.add_enabled(
                false,
                egui::Button::new(format!("Already in Easy Block: {}", mode.label())),
            );
            None
        }
        AddMenu::Available => {
            let mut picked = None;
            ui.menu_button("Add to Easy Block", |ui| {
                for m in ADD_ORDER {
                    if ui.button(m.label()).clicked() {
                        picked = Some(m);
                        ui.close();
                    }
                }
            });
            picked
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::path_key;
    use std::path::PathBuf;

    #[test]
    fn explorer_select_arg_quotes_path() {
        assert_eq!(
            explorer_select_arg(Path::new(r"C:\Program Files\A, B\ü.exe")),
            "/select,\"C:\\Program Files\\A, B\\ü.exe\""
        );
    }

    /// A stand-in for `Service::entry_mode_for` over a fixed list of entries.
    fn lookup<'a>(entries: &'a [(&'a str, Mode)]) -> impl Fn(&Path) -> Option<Mode> + 'a {
        move |p: &Path| {
            entries
                .iter()
                .find(|(e, _)| path_key(Path::new(e)) == path_key(p))
                .map(|(_, m)| *m)
        }
    }

    #[test]
    fn add_menu_states() {
        let entries = [(r"C:\Apps\Cam.exe", Mode::Blocked)];
        let p = PathBuf::from(r"c:\apps\CAM.exe");
        let other = PathBuf::from(r"C:\Apps\Other.exe");
        let m = || Some(lookup(&entries));

        assert_eq!(add_menu_state(None, m(), false), AddMenu::NoPath);
        assert_eq!(add_menu_state(None, m(), true), AddMenu::NoPath);
        assert_eq!(add_menu_state(Some(&other), m(), true), AddMenu::ReadOnly);
        assert_eq!(
            add_menu_state(Some(&p), m(), false),
            AddMenu::Already(Mode::Blocked)
        );
        assert_eq!(
            add_menu_state(Some(&p), m(), true),
            AddMenu::Already(Mode::Blocked)
        );
        assert_eq!(add_menu_state(Some(&other), m(), false), AddMenu::Available);
    }

    #[test]
    fn allowed_entries_show_as_already_added() {
        let entries = [(r"C:\Apps\Free.exe", Mode::Allowed)];
        let p = PathBuf::from(r"C:\Apps\Free.exe");
        assert_eq!(
            add_menu_state(Some(&p), Some(lookup(&entries)), false),
            AddMenu::Already(Mode::Allowed)
        );
    }

    #[test]
    fn no_service_disables_add_even_when_elevated() {
        let p = PathBuf::from(r"C:\Apps\Cam.exe");
        let none: Option<fn(&Path) -> Option<Mode>> = None;
        assert_eq!(add_menu_state(Some(&p), none, false), AddMenu::Unavailable);
        assert_eq!(add_menu_state(Some(&p), none, true), AddMenu::Unavailable);
        assert_eq!(add_menu_state(None, none, false), AddMenu::NoPath);
    }

    #[test]
    fn add_submenu_order_matches_spec() {
        assert_eq!(ADD_ORDER, [Mode::HomeOnly, Mode::Blocked, Mode::Allowed]);
        // Every mode is offered exactly once.
        for m in Mode::ALL {
            assert_eq!(ADD_ORDER.iter().filter(|&&x| x == m).count(), 1);
        }
    }

    #[test]
    fn nearest_existing_dir_walks_up() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        // A directory is its own nearest folder.
        assert_eq!(
            nearest_existing_dir(&sub, Path::is_dir),
            Some(sub.as_path())
        );
        // A missing file in an existing folder: that folder.
        let gone = sub.join("gone.exe");
        assert_eq!(
            nearest_existing_dir(&gone, Path::is_dir),
            Some(sub.as_path())
        );
        // Several missing levels: the first one that exists.
        let deep = sub.join("a").join("b").join("gone.exe");
        assert_eq!(
            nearest_existing_dir(&deep, Path::is_dir),
            Some(sub.as_path())
        );
        // Nothing exists at all.
        assert_eq!(
            nearest_existing_dir(Path::new(r"Q:\x\y.exe"), |_| false),
            None
        );
        assert_eq!(
            nearest_existing_dir(Path::new(r"rel\y.exe"), |_| false),
            None
        );
    }
}
