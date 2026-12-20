//! The Apps tab: add, change, and remove managed apps and folders.

use std::path::{Path, PathBuf};

use eframe::egui::{self, RichText};

use crate::app::{push_banner, Banner, BannerKind};
use crate::firewall::com::ComFirewall;
use crate::model::Mode;
use crate::service::Service;
use crate::settings::EntryKind;
use crate::ui::{file_actions, process_picker};

/// The "Choose access" modal state: what is about to be added and with which mode.
#[derive(Debug, Clone)]
pub struct PendingAdd {
    pub kind: EntryKind,
    pub path: PathBuf,
    /// Defaults to `Mode::HomeOnly`.
    pub mode: Mode,
}

impl PendingAdd {
    pub fn new(kind: EntryKind, path: PathBuf) -> Self {
        PendingAdd {
            kind,
            path,
            mode: Mode::HomeOnly,
        }
    }
}

struct PickerState {
    programs: Vec<PathBuf>,
    search: String,
}

/// UI state owned by the Apps tab.
#[derive(Default)]
pub struct AppsTabState {
    search: String,
    pub pending_add: Option<PendingAdd>,
    picker: Option<PickerState>,
    /// (entry index, display name) awaiting remove confirmation.
    confirm_remove: Option<(usize, String)>,
}

/// File or folder name of `path`, falling back to the whole path.
pub fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| path.display().to_string())
}

/// Case-insensitive match of `query` against the name and the full path. Empty matches all.
pub fn matches_search(path: &Path, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    display_name(path).to_lowercase().contains(&q)
        || path.to_string_lossy().to_lowercase().contains(&q)
}

fn mode_help(mode: Mode) -> &'static str {
    match mode {
        Mode::Allowed => "No restrictions from Easy Block.",
        Mode::HomeOnly => {
            "Can reach devices in your home (cameras, printers, NAS) but not the internet."
        }
        Mode::Blocked => "No network access at all.",
    }
}

/// Right-click menu for an entry's name/path area: open its location, copy its path.
/// For a folder entry, "Open file location" opens the folder itself.
fn entry_context_menu(area: &egui::Response, path: &Path, banners: &mut Vec<Banner>) {
    // The vertical block only senses hover; re-interact over its rect to catch right-clicks.
    let area = area.interact(egui::Sense::click());
    area.context_menu(|ui| file_actions::path_menu_items(ui, Some(path), banners));
}

enum Action {
    SetMode(usize, Mode),
    AskRemove(usize),
}

pub fn show(
    ui: &mut egui::Ui,
    state: &mut AppsTabState,
    service: Option<&mut Service<ComFirewall>>,
    read_only: bool,
    banners: &mut Vec<Banner>,
) {
    let Some(service) = service else {
        ui.label("Easy Block could not start, so there is nothing to show here.");
        return;
    };
    let can_change = !read_only;

    ui.horizontal(|ui| {
        ui.add_enabled_ui(can_change, |ui| {
            if ui.button("+ Add app…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("Programs", &["exe"])
                    .pick_file()
                {
                    state.pending_add = Some(PendingAdd::new(EntryKind::App, p));
                }
            }
            if ui.button("+ Add folder…").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    state.pending_add = Some(PendingAdd::new(EntryKind::Folder, p));
                }
            }
            if ui.button("+ Pick running app…").clicked() {
                state.picker = Some(PickerState {
                    programs: process_picker::list_running_programs(),
                    search: String::new(),
                });
            }
            if ui.button("Re-scan").clicked() {
                match service.rescan() {
                    Ok(notices) if notices.is_empty() => push_banner(
                        banners,
                        BannerKind::Info,
                        "Re-scan finished. Nothing has changed.",
                    ),
                    Ok(notices) => {
                        for n in notices {
                            push_banner(banners, BannerKind::Info, n);
                        }
                    }
                    Err(e) => {
                        push_banner(banners, BannerKind::Error, format!("Re-scan failed: {e}"))
                    }
                }
            }
        });
        ui.add(
            egui::TextEdit::singleline(&mut state.search)
                .hint_text("Search apps…")
                .desired_width(220.0),
        );
    });
    ui.separator();

    let mut actions = Vec::new();
    let mut shown = 0;
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for (idx, entry) in service.entries().iter().enumerate() {
                if !matches_search(&entry.path, &state.search) {
                    continue;
                }
                shown += 1;
                ui.horizontal(|ui| {
                    let name_area = ui
                        .vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(display_name(&entry.path)).strong());
                                if service.is_missing(idx) {
                                    ui.label(
                                        RichText::new("Missing")
                                            .color(egui::Color32::from_rgb(200, 60, 40))
                                            .small(),
                                    );
                                }
                            });
                            ui.label(RichText::new(entry.path.display().to_string()).weak());
                        })
                        .response;
                    entry_context_menu(&name_area, &entry.path, banners);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_enabled_ui(can_change, |ui| {
                            if ui
                                .button("✕")
                                .on_hover_text("Remove from Easy Block")
                                .clicked()
                            {
                                actions.push(Action::AskRemove(idx));
                            }
                            // Right-to-left layout: add in reverse so they read Allowed → Blocked.
                            let mut mode = entry.mode;
                            for m in Mode::ALL.iter().rev() {
                                ui.radio_value(&mut mode, *m, m.label());
                            }
                            if mode != entry.mode {
                                actions.push(Action::SetMode(idx, mode));
                            }
                        });
                    });
                });
                if entry.kind == EntryKind::Folder {
                    egui::CollapsingHeader::new(format!(
                        "{} program(s) in this folder",
                        entry.known_exes.len()
                    ))
                    .id_salt(("folder_exes", idx))
                    .show(ui, |ui| {
                        for exe in &entry.known_exes {
                            ui.label(RichText::new(exe.display().to_string()).weak());
                        }
                    });
                }
                ui.separator();
            }
            if service.entries().is_empty() {
                ui.label("Nothing here yet. Use “+ Add app…” to choose a program to manage.");
            } else if shown == 0 {
                ui.label("No apps match your search.");
            }
        });

    for action in actions {
        match action {
            Action::SetMode(idx, mode) => {
                if let Err(e) = service.set_mode(idx, mode) {
                    push_banner(
                        banners,
                        BannerKind::Error,
                        format!("Could not change access: {e}"),
                    );
                }
            }
            Action::AskRemove(idx) => {
                if let Some(e) = service.entries().get(idx) {
                    state.confirm_remove = Some((idx, display_name(&e.path)));
                }
            }
        }
    }

    let ctx = ui.ctx().clone();
    show_picker(&ctx, state);
    show_choose_access(&ctx, state, service, banners);
    show_confirm_remove(&ctx, state, service, banners);
}

fn show_picker(ctx: &egui::Context, state: &mut AppsTabState) {
    let Some(picker) = state.picker.as_mut() else {
        return;
    };
    let mut chosen: Option<PathBuf> = None;
    let mut close = false;
    let resp = egui::Modal::new(egui::Id::unique("process_picker")).show(ctx, |ui| {
        ui.set_width(520.0);
        ui.heading("Pick a running app");
        ui.add(
            egui::TextEdit::singleline(&mut picker.search)
                .hint_text("Search…")
                .desired_width(f32::INFINITY),
        );
        egui::ScrollArea::vertical()
            .max_height(320.0)
            .show(ui, |ui| {
                for p in picker
                    .programs
                    .iter()
                    .filter(|p| matches_search(p, &picker.search))
                {
                    let text = format!("{}   {}", display_name(p), p.display());
                    if ui.selectable_label(false, text).clicked() {
                        chosen = Some(p.clone());
                    }
                }
            });
        if ui.button("Cancel").clicked() {
            close = true;
        }
    });
    if resp.should_close() {
        close = true;
    }
    if let Some(p) = chosen {
        state.pending_add = Some(PendingAdd::new(EntryKind::App, p));
        state.picker = None;
    } else if close {
        state.picker = None;
    }
}

fn show_choose_access(
    ctx: &egui::Context,
    state: &mut AppsTabState,
    service: &mut Service<ComFirewall>,
    banners: &mut Vec<Banner>,
) {
    let Some(pending) = state.pending_add.as_mut() else {
        return;
    };
    let mut apply = false;
    let mut cancel = false;
    let resp = egui::Modal::new(egui::Id::unique("choose_access")).show(ctx, |ui| {
        ui.set_width(420.0);
        ui.heading("Choose access");
        ui.label(RichText::new(display_name(&pending.path)).strong());
        ui.label(RichText::new(pending.path.display().to_string()).weak());
        ui.add_space(6.0);
        for m in Mode::ALL {
            ui.radio_value(&mut pending.mode, m, m.label());
            ui.label(RichText::new(mode_help(m)).weak());
            ui.add_space(4.0);
        }
        ui.horizontal(|ui| {
            apply = ui.button("Apply").clicked();
            cancel = ui.button("Cancel").clicked();
        });
    });
    if resp.should_close() {
        cancel = true;
    }
    if apply {
        let p = pending.clone();
        let result = match p.kind {
            EntryKind::App => service.add_app(&p.path, p.mode),
            EntryKind::Folder => service.add_folder(&p.path, p.mode).map(|n| {
                push_banner(
                    banners,
                    BannerKind::Info,
                    format!("Found {n} program(s) in {}.", display_name(&p.path)),
                );
            }),
        };
        if let Err(e) = result {
            push_banner(banners, BannerKind::Error, format!("Could not add it: {e}"));
        }
        state.pending_add = None;
    } else if cancel {
        state.pending_add = None;
    }
}

fn show_confirm_remove(
    ctx: &egui::Context,
    state: &mut AppsTabState,
    service: &mut Service<ComFirewall>,
    banners: &mut Vec<Banner>,
) {
    let Some((idx, name)) = state.confirm_remove.clone() else {
        return;
    };
    let mut remove = false;
    let mut cancel = false;
    let resp = egui::Modal::new(egui::Id::unique("confirm_remove")).show(ctx, |ui| {
        ui.set_width(380.0);
        ui.label(format!(
            "Remove {name} from Easy Block? Its rules will be deleted and it will have normal network access."
        ));
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            remove = ui.button("Remove").clicked();
            cancel = ui.button("Cancel").clicked();
        });
    });
    if remove {
        if let Err(e) = service.remove_entry(idx) {
            push_banner(
                banners,
                BannerKind::Error,
                format!("Could not remove it: {e}"),
            );
        }
        state.confirm_remove = None;
    } else if cancel || resp.should_close() {
        state.confirm_remove = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_name_is_file_or_folder_name() {
        assert_eq!(
            display_name(Path::new(r"C:\Apps\Ezviz\ezviz.exe")),
            "ezviz.exe"
        );
        assert_eq!(display_name(Path::new(r"C:\Apps\Ezviz")), "Ezviz");
    }

    #[test]
    fn display_name_falls_back_to_full_path() {
        assert_eq!(display_name(Path::new("")), "");
        assert_eq!(display_name(Path::new("..")), "..");
        assert_eq!(display_name(Path::new(r"C:\")), r"C:\");
    }

    #[test]
    fn search_is_case_insensitive_on_name_and_path() {
        let p = Path::new(r"C:\Program Files\EZVIZ Studio\Ezviz.exe");
        assert!(matches_search(p, ""));
        assert!(matches_search(p, "  "));
        assert!(matches_search(p, "ezviz.EXE"));
        assert!(matches_search(p, "program files"));
        assert!(!matches_search(p, "chrome"));
    }
}
