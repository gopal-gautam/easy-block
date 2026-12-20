//! Main window: tabs, banners and status bar. Every change goes through the `Service`.

use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};

use crate::elevation::is_elevated;
use crate::firewall::com::ComFirewall;
use crate::service::Service;
use crate::settings::default_dir;
use crate::ui::apps_tab::{self, AppsTabState};
use crate::ui::blocked_tab::{self, BlockedState};
use crate::ui::connections_tab::{self, ConnectionsState};
use crate::ui::settings_tab::{self, SettingsState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Apps,
    Connections,
    Blocked,
    Settings,
}

impl Tab {
    const ALL: [(Tab, &'static str); 4] = [
        (Tab::Apps, "Apps"),
        (Tab::Connections, "Connections"),
        (Tab::Blocked, "Blocked"),
        (Tab::Settings, "Settings"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerKind {
    Info,
    Warn,
    Error,
}

/// A dismissable message shown under the tab bar.
#[derive(Debug, Clone)]
pub struct Banner {
    pub kind: BannerKind,
    pub text: String,
}

pub fn push_banner(banners: &mut Vec<Banner>, kind: BannerKind, text: impl Into<String>) {
    banners.push(Banner {
        kind,
        text: text.into(),
    });
}

/// Maps a tab name (case-insensitive) to a `Tab`; anything unknown or missing is `Apps`.
#[cfg(any(test, feature = "unelevated"))]
pub fn start_tab_from(value: Option<&str>) -> Tab {
    match value.map(str::to_ascii_lowercase).as_deref() {
        Some("connections") => Tab::Connections,
        Some("blocked") => Tab::Blocked,
        Some("settings") => Tab::Settings,
        _ => Tab::Apps,
    }
}

const FIREWALL_REFRESH: Duration = Duration::from_secs(5);

pub struct EasyBlockApp {
    tab: Tab,
    service: Option<Service<ComFirewall>>,
    banners: Vec<Banner>,
    read_only: bool,
    apps: AppsTabState,
    connections: ConnectionsState,
    blocked: BlockedState,
    settings: SettingsState,
    firewall_on: bool,
    firewall_checked: Instant,
}

impl EasyBlockApp {
    /// Must run on the UI thread: `ComFirewall` is not `Send`.
    pub fn new() -> Self {
        let read_only = !is_elevated();
        let mut banners = Vec::new();
        let mut service = None;

        match ComFirewall::new() {
            Ok(fw) => {
                let (mut svc, warnings) = Service::new(fw, default_dir().join("settings.json"));
                for w in warnings {
                    push_banner(&mut banners, BannerKind::Warn, w);
                }
                // Without admin rights the firewall cannot be changed; skip reconciling.
                if !read_only {
                    match svc.startup() {
                        Ok(notices) => {
                            for n in notices {
                                push_banner(&mut banners, BannerKind::Info, n);
                            }
                        }
                        Err(e) => push_banner(
                            &mut banners,
                            BannerKind::Error,
                            format!("Could not apply your rules: {e}"),
                        ),
                    }
                }
                if !svc.firewall_enabled() {
                    push_banner(
                        &mut banners,
                        BannerKind::Warn,
                        "Windows Firewall is turned off — Easy Block's rules have no effect until it is turned on.",
                    );
                }
                service = Some(svc);
            }
            Err(e) => push_banner(
                &mut banners,
                BannerKind::Error,
                format!("Easy Block could not connect to Windows Firewall: {e}"),
            ),
        }
        if read_only {
            push_banner(
                &mut banners,
                BannerKind::Warn,
                "Easy Block is not running as administrator, so changes are disabled. Right-click it and choose \"Run as administrator\".",
            );
        }

        let firewall_on = service.as_ref().is_some_and(|s| s.firewall_enabled());
        // Dev-only (unelevated build): lets the perf script open a chosen tab.
        #[cfg(feature = "unelevated")]
        let tab = start_tab_from(std::env::var("EASY_BLOCK_START_TAB").ok().as_deref());
        #[cfg(not(feature = "unelevated"))]
        let tab = Tab::Apps;
        EasyBlockApp {
            tab,
            service,
            banners,
            read_only,
            apps: AppsTabState::default(),
            connections: ConnectionsState::default(),
            blocked: BlockedState::default(),
            settings: SettingsState::default(),
            firewall_on,
            firewall_checked: Instant::now(),
        }
    }

    fn show_banners(&mut self, ui: &mut egui::Ui) {
        let mut dismiss = None;
        for (i, b) in self.banners.iter().enumerate() {
            let (fill, label) = match b.kind {
                BannerKind::Info => (Color32::from_rgb(40, 70, 110), "Info"),
                BannerKind::Warn => (Color32::from_rgb(120, 90, 20), "Warning"),
                BannerKind::Error => (Color32::from_rgb(130, 40, 40), "Error"),
            };
            egui::Frame::new()
                .fill(fill)
                .inner_margin(6.0)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("{label}:"))
                                .strong()
                                .color(Color32::WHITE),
                        );
                        ui.label(RichText::new(&b.text).color(Color32::WHITE));
                        if ui.button("✕").on_hover_text("Dismiss").clicked() {
                            dismiss = Some(i);
                        }
                    });
                });
        }
        if let Some(i) = dismiss {
            self.banners.remove(i);
        }
    }
}

impl Default for EasyBlockApp {
    fn default() -> Self {
        Self::new()
    }
}

impl eframe::App for EasyBlockApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.firewall_checked.elapsed() >= FIREWALL_REFRESH {
            if let Some(s) = &self.service {
                self.firewall_on = s.firewall_enabled();
            }
            self.firewall_checked = Instant::now();
        }
        ui.ctx().request_repaint_after(FIREWALL_REFRESH);

        blocked_tab::startup(
            &mut self.blocked,
            self.service.as_mut(),
            self.read_only,
            ui.ctx(),
            &mut self.banners,
        );

        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                for (tab, label) in Tab::ALL {
                    ui.selectable_value(&mut self.tab, tab, label);
                }
            });
            self.show_banners(ui);
        });

        egui::Panel::bottom("status").show(ui, |ui| {
            let count = self.service.as_ref().map_or(0, |s| s.entries().len());
            let fw = if self.firewall_on { "ON" } else { "OFF" };
            ui.label(format!("{count} apps managed · Windows Firewall: {fw}"));
        });

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Apps => apps_tab::show(
                ui,
                &mut self.apps,
                self.service.as_mut(),
                self.read_only,
                &mut self.banners,
            ),
            Tab::Connections => connections_tab::show(
                ui,
                &mut self.connections,
                self.service.as_mut(),
                self.read_only,
                &mut self.banners,
            ),
            Tab::Blocked => blocked_tab::show(
                ui,
                &mut self.blocked,
                self.service.as_mut(),
                self.read_only,
                &mut self.banners,
            ),
            Tab::Settings => settings_tab::show(
                ui,
                &mut self.settings,
                &mut self.blocked,
                self.service.as_mut(),
                self.read_only,
                &mut self.banners,
            ),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_tab_parses_names() {
        assert_eq!(start_tab_from(Some("connections")), Tab::Connections);
        assert_eq!(start_tab_from(Some("Apps")), Tab::Apps);
        assert_eq!(start_tab_from(Some("BLOCKED")), Tab::Blocked);
        assert_eq!(start_tab_from(Some("Settings")), Tab::Settings);
        assert_eq!(start_tab_from(None), Tab::Apps);
        assert_eq!(start_tab_from(Some("nonsense")), Tab::Apps);
    }
}
