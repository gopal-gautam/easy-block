//! Shared right-click actions: open a file's folder, copy its path, add it to Easy Block.

use std::collections::HashMap;
use std::path::Path;

use eframe::egui;

use crate::app::{push_banner, Banner, BannerKind};
use crate::model::{path_key, Mode};

/// Hover text for the disabled "Add to Easy Block" item when the app is read-only.
pub const READ_ONLY_HOVER: &str = "Run Easy Block as administrator to make changes.";

/// The argument that makes File Explorer open a folder with `path` highlighted.
pub fn explorer_select_arg(path: &Path) -> String {
    format!("/select,\"{}\"", path.display())
}

/// Opens File Explorer at `path`: highlighted in its folder, or the folder itself when
/// `path` is a directory. Spawns and returns without waiting.
pub fn open_file_location(path: &Path) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new("explorer.exe");
    if path.is_dir() {
        cmd.arg(path);
    } else {
        // Rust's own quoting would mangle explorer's `/select,"..."` syntax.
        cmd.raw_arg(explorer_select_arg(path));
    }
    cmd.spawn().map(|_| ())
}

/// What the "Add to Easy Block" menu item should do.
#[derive(Debug, PartialEq, Eq)]
pub enum AddMenu {
    NoPath,
    ReadOnly,
    Already(Mode),
    Available,
}

pub fn add_menu_state(
    exe: Option<&Path>,
    managed: &HashMap<String, Mode>,
    read_only: bool,
) -> AddMenu {
    let Some(exe) = exe else {
        return AddMenu::NoPath;
    };
    if let Some(mode) = managed.get(&path_key(exe)) {
        return AddMenu::Already(*mode);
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
                for m in Mode::ALL {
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
    use std::path::PathBuf;

    #[test]
    fn explorer_select_arg_quotes_path() {
        assert_eq!(
            explorer_select_arg(Path::new(r"C:\Program Files\A, B\ü.exe")),
            "/select,\"C:\\Program Files\\A, B\\ü.exe\""
        );
    }

    #[test]
    fn add_menu_states() {
        let mut managed = HashMap::new();
        managed.insert(path_key(Path::new(r"C:\Apps\Cam.exe")), Mode::Blocked);
        let p = PathBuf::from(r"c:\apps\CAM.exe");
        let other = PathBuf::from(r"C:\Apps\Other.exe");

        assert_eq!(add_menu_state(None, &managed, false), AddMenu::NoPath);
        assert_eq!(add_menu_state(None, &managed, true), AddMenu::NoPath);
        assert_eq!(
            add_menu_state(Some(&other), &managed, true),
            AddMenu::ReadOnly
        );
        assert_eq!(
            add_menu_state(Some(&p), &managed, false),
            AddMenu::Already(Mode::Blocked)
        );
        assert_eq!(
            add_menu_state(Some(&p), &managed, true),
            AddMenu::Already(Mode::Blocked)
        );
        assert_eq!(
            add_menu_state(Some(&other), &managed, false),
            AddMenu::Available
        );
    }
}
