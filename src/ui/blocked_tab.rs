//! The Blocked tab: connection attempts the firewall stopped, read from the Security log.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use eframe::egui;
use egui_extras::{Column, TableBuilder};

use crate::app::{push_banner, Banner, BannerKind};
use crate::firewall::com::ComFirewall;
use crate::model::{path_key, Mode};
use crate::monitor::audit::{enable_logging, restore_logging};
use crate::monitor::blocked::{
    direction_label, protocol_name, subscribe, BlockedEvent, BlockedLog, Subscription,
};
use crate::service::Service;
use crate::ui::apps_tab::display_name;

const ENABLE_WARNING: &str = "This turns on a Windows security-logging setting so Easy Block can see what the firewall blocks. It may add many entries to the Windows Security log. Turning it off here restores your previous setting.";
const EMPTY_TEXT: &str =
    "No blocked attempts yet. Try using an app you've set to Home network only or Blocked.";

/// UI state owned by the Blocked tab.
pub struct BlockedState {
    pub log: Arc<Mutex<BlockedLog>>,
    subscription: Option<Subscription>,
    /// Whether the automatic start-up subscription has been attempted.
    startup_done: bool,
    only_managed: bool,
    confirm_enable: bool,
}

impl Default for BlockedState {
    fn default() -> Self {
        BlockedState {
            log: Arc::default(),
            subscription: None,
            startup_done: false,
            only_managed: true,
            confirm_enable: false,
        }
    }
}

/// Events to show: all, or only those of programs Easy Block manages.
pub fn filter_blocked<'a>(
    events: impl IntoIterator<Item = &'a BlockedEvent>,
    only_managed: bool,
    managed: &HashMap<String, Mode>,
) -> Vec<&'a BlockedEvent> {
    events
        .into_iter()
        .filter(|e| !only_managed || managed.contains_key(&path_key(&e.app)))
        .collect()
}

fn lock(log: &Mutex<BlockedLog>) -> MutexGuard<'_, BlockedLog> {
    log.lock().unwrap_or_else(PoisonError::into_inner)
}

/// (Re)starts the Security-log subscription. Clears the log first because a new
/// subscription back-fills the last 15 minutes.
fn start_subscription(state: &mut BlockedState, ctx: &egui::Context, banners: &mut Vec<Banner>) {
    state.subscription = None;
    lock(&state.log).clear();
    let repaint_ctx = ctx.clone();
    match subscribe(Arc::clone(&state.log), move || {
        repaint_ctx.request_repaint()
    }) {
        Ok(sub) => state.subscription = Some(sub),
        Err(e) => {
            log::error!("could not read blocked attempts: {e:#}");
            push_banner(
                banners,
                BannerKind::Error,
                format!("Could not read blocked attempts: {e:#}"),
            );
        }
    }
}

fn save(service: &Service<ComFirewall>, banners: &mut Vec<Banner>) {
    if let Err(e) = service.save() {
        log::error!("could not save settings: {e:#}");
        push_banner(
            banners,
            BannerKind::Error,
            format!("Could not save settings: {e:#}"),
        );
    }
}

/// Turns on Windows logging, saves, and starts listening. If listening fails the logging
/// setting stays on (it is saved, so it can be restored later).
pub fn turn_on(
    state: &mut BlockedState,
    service: &mut Service<ComFirewall>,
    ctx: &egui::Context,
    banners: &mut Vec<Banner>,
) {
    if let Err(e) = enable_logging(&mut service.settings_mut().audit) {
        log::error!("could not turn on logging: {e:#}");
        push_banner(
            banners,
            BannerKind::Error,
            format!("Could not turn on logging: {e:#}"),
        );
        return;
    }
    save(service, banners);
    start_subscription(state, ctx, banners);
}

/// Stops listening, restores the previous Windows logging setting and saves. If restoring
/// fails, listening continues and an error is shown.
pub fn turn_off(
    state: &mut BlockedState,
    service: &mut Service<ComFirewall>,
    banners: &mut Vec<Banner>,
) {
    if let Err(e) = restore_logging(&mut service.settings_mut().audit) {
        log::error!("could not restore logging setting: {e:#}");
        push_banner(
            banners,
            BannerKind::Error,
            format!("Could not restore the Windows logging setting: {e:#}"),
        );
        return;
    }
    state.subscription = None;
    save(service, banners);
}

/// Subscribes once at start-up when Easy Block turned logging on in an earlier session.
pub fn startup(
    state: &mut BlockedState,
    service: Option<&mut Service<ComFirewall>>,
    read_only: bool,
    ctx: &egui::Context,
    banners: &mut Vec<Banner>,
) {
    if state.startup_done {
        return;
    }
    state.startup_done = true;
    if read_only {
        return;
    }
    if let Some(service) = service {
        if service.settings_mut().audit.enabled_by_us {
            start_subscription(state, ctx, banners);
        }
    }
}

pub fn show(
    ui: &mut egui::Ui,
    state: &mut BlockedState,
    service: Option<&mut Service<ComFirewall>>,
    read_only: bool,
    banners: &mut Vec<Banner>,
) {
    let Some(service) = service else {
        ui.label("Easy Block could not start, so there is nothing to show here.");
        return;
    };
    let ctx = ui.ctx().clone();
    let logging_on = service.settings_mut().audit.enabled_by_us;
    let managed = service.managed_modes();
    let mut clear = false;
    let mut export = false;

    ui.horizontal(|ui| {
        ui.add_enabled_ui(!read_only, |ui| {
            let mut on = logging_on;
            if ui.checkbox(&mut on, "Record blocked attempts").changed() {
                if on {
                    state.confirm_enable = true;
                } else {
                    turn_off(state, service, banners);
                }
            }
        });
        ui.checkbox(&mut state.only_managed, "Only managed apps");
        clear = ui.button("Clear").clicked();
        export = ui.button("Export CSV…").clicked();
    });
    ui.separator();

    if clear {
        lock(&state.log).clear();
    }
    if export {
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name("easy-block-blocked.csv")
            .add_filter("CSV", &["csv"])
            .save_file()
        {
            let csv = lock(&state.log).to_csv();
            if let Err(e) = std::fs::write(&path, csv) {
                push_banner(
                    banners,
                    BannerKind::Error,
                    format!("Could not save {}: {e}", path.display()),
                );
            }
        }
    }

    {
        let guard = lock(&state.log);
        let rows = filter_blocked(guard.events.iter().rev(), state.only_managed, &managed);
        if rows.is_empty() {
            ui.label(EMPTY_TEXT);
        } else {
            let line = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .auto_shrink([false, false])
                .column(Column::initial(140.0))
                .column(Column::initial(160.0).clip(true))
                .column(Column::initial(80.0))
                .column(Column::initial(170.0).clip(true))
                .column(Column::initial(100.0))
                .column(Column::remainder().at_least(60.0))
                .header(line, |mut h| {
                    for name in ["Time", "App", "Direction", "Remote", "Where", "Protocol"] {
                        h.col(|ui| {
                            ui.strong(name);
                        });
                    }
                })
                .body(|body| {
                    body.rows(line, rows.len(), |mut row| {
                        let e = rows[row.index()];
                        row.col(|ui| {
                            ui.label(&e.time);
                        });
                        row.col(|ui| {
                            ui.label(display_name(&e.app))
                                .on_hover_text(e.app.display().to_string());
                        });
                        row.col(|ui| {
                            ui.label(direction_label(e.direction));
                        });
                        row.col(|ui| {
                            ui.label(format!("{}:{}", e.remote, e.remote_port));
                        });
                        row.col(|ui| {
                            ui.label(e.scope.label());
                        });
                        row.col(|ui| {
                            ui.label(protocol_name(e.protocol));
                        });
                    });
                });
        }
    }

    if state.confirm_enable {
        let mut yes = false;
        let mut no = false;
        let resp = egui::Modal::new(egui::Id::unique("confirm_logging")).show(&ctx, |ui| {
            ui.set_width(420.0);
            ui.label(ENABLE_WARNING);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                yes = ui.button("Turn on").clicked();
                no = ui.button("Cancel").clicked();
            });
        });
        if yes {
            state.confirm_enable = false;
            turn_on(state, service, &ctx, banners);
        } else if no || resp.should_close() {
            state.confirm_enable = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Direction;
    use crate::net::ranges::Scope;
    use std::path::{Path, PathBuf};

    fn ev(app: &str) -> BlockedEvent {
        BlockedEvent {
            time: "2026-12-19 10:00:00".into(),
            app: PathBuf::from(app),
            direction: Direction::Outbound,
            remote: "8.8.8.8".parse().unwrap(),
            remote_port: 443,
            protocol: 6,
            scope: Scope::Internet,
        }
    }

    #[test]
    fn only_managed_filters_by_path_key() {
        let events = [ev(r"C:\A\Cam.exe"), ev(r"C:\b\other.exe")];
        let managed = HashMap::from([(path_key(Path::new(r"c:\a\cam.EXE")), Mode::HomeOnly)]);
        let out = filter_blocked(events.iter(), true, &managed);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].app, Path::new(r"C:\A\Cam.exe"));
        assert_eq!(filter_blocked(events.iter(), false, &managed).len(), 2);
        assert!(filter_blocked(events.iter(), true, &HashMap::new()).is_empty());
    }

    #[test]
    fn protocol_display() {
        assert_eq!(protocol_name(6), "TCP");
        assert_eq!(protocol_name(17), "UDP");
        assert_eq!(protocol_name(99), "99");
    }
}
