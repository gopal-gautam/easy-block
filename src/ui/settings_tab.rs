//! The Settings tab: undo everything, re-scan, and where things live.

use eframe::egui::{self, RichText};

use crate::app::{push_banner, Banner, BannerKind};
use crate::firewall::com::ComFirewall;
use crate::service::Service;
use crate::settings::default_dir;
use crate::ui::blocked_tab::{self, BlockedState};

const REPO_URL: &str = "https://github.com/gopal-gautam/easy-block";

/// UI state owned by the Settings tab.
#[derive(Default)]
pub struct SettingsState {
    confirm_remove_all: bool,
}

pub fn show(
    ui: &mut egui::Ui,
    state: &mut SettingsState,
    blocked: &mut BlockedState,
    service: Option<&mut Service<ComFirewall>>,
    read_only: bool,
    banners: &mut Vec<Banner>,
) {
    let Some(service) = service else {
        ui.label("Easy Block could not start, so there is nothing to show here.");
        return;
    };
    let can_change = !read_only;
    let logging_on = service.settings_mut().audit.enabled_by_us;

    ui.add_enabled_ui(can_change, |ui| {
        ui.heading("Rules");
        ui.horizontal(|ui| {
            if ui.button("Remove all Easy Block rules").clicked() {
                state.confirm_remove_all = true;
            }
            if ui.button("Re-scan folders").clicked() {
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
        ui.add_space(8.0);
        ui.heading("Windows logging");
        ui.add_enabled_ui(logging_on, |ui| {
            if ui.button("Restore Windows logging setting").clicked() {
                blocked_tab::turn_off(blocked, service, banners);
            }
        });
    });

    ui.add_space(8.0);
    ui.heading("Files");
    let dir = default_dir();
    ui.horizontal(|ui| {
        ui.label(dir.display().to_string());
        if ui.button("Open folder").clicked() {
            // explorer.exe returns exit code 1 even on success, so only spawn errors matter.
            if let Err(e) = std::process::Command::new("explorer.exe").arg(&dir).spawn() {
                push_banner(
                    banners,
                    BannerKind::Error,
                    format!("Could not open the folder: {e}"),
                );
            }
        }
    });

    ui.add_space(8.0);
    ui.heading("About");
    ui.label(RichText::new(format!("Easy Block {}", env!("CARGO_PKG_VERSION"))).strong());
    ui.label("License: MIT OR Apache-2.0");
    ui.hyperlink_to(REPO_URL, REPO_URL);

    if state.confirm_remove_all {
        let mut yes = false;
        let mut no = false;
        let resp = egui::Modal::new(egui::Id::unique("confirm_remove_all")).show(ui.ctx(), |ui| {
            ui.set_width(400.0);
            ui.label("Remove every Easy Block rule? All apps will have normal network access again, and your list of apps will be emptied.");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                yes = ui.button("Remove all").clicked();
                no = ui.button("Cancel").clicked();
            });
        });
        if yes {
            state.confirm_remove_all = false;
            match service.remove_all_rules() {
                Ok(n) => push_banner(banners, BannerKind::Info, format!("Removed {n} rules.")),
                Err(e) => push_banner(
                    banners,
                    BannerKind::Error,
                    format!("Could not remove the rules: {e:#}"),
                ),
            }
        } else if no || resp.should_close() {
            state.confirm_remove_all = false;
        }
    }
}
