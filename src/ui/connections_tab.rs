//! The Connections tab: what every program is talking to right now.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};

use crate::app::{push_banner, Banner, BannerKind};
use crate::firewall::com::ComFirewall;
use crate::model::{path_key, Mode};
use crate::monitor::connections::{
    filter, is_leak, spawn_poller, ConnFilter, Connection, Proto, StateFilter,
};
use crate::monitor::process_info::owner_label;
use crate::service::Service;
use crate::ui::apps_tab::display_name;
use crate::ui::file_actions;

const LEAK_COLOR: Color32 = Color32::from_rgb(230, 80, 70);
const UDP_REMOTE_HELP: &str = "UDP has no fixed remote address.";

/// UI state owned by the Connections tab.
#[derive(Default)]
pub struct ConnectionsState {
    rows: Arc<Mutex<Vec<Connection>>>,
    poller_started: bool,
    filter: ConnFilter,
}

/// Hover text for a connection that should have been stopped by the app's rule.
pub fn leak_tooltip(mode: Mode) -> String {
    format!(
        "This app is set to {} but still has an internet connection. It probably connected before the rule was added — restart the app.",
        mode.label()
    )
}

/// What the Remote column shows: `—` when there is no remote address (UDP, listeners).
pub fn remote_text(c: &Connection) -> String {
    c.remote.map_or_else(|| "—".to_string(), |r| r.to_string())
}

fn proto_text(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "TCP",
        Proto::Udp => "UDP",
    }
}

pub fn show(
    ui: &mut egui::Ui,
    state: &mut ConnectionsState,
    service: Option<&mut Service<ComFirewall>>,
    read_only: bool,
    banners: &mut Vec<Banner>,
) {
    if !state.poller_started {
        state.poller_started = true;
        let ctx = ui.ctx().clone();
        spawn_poller(Arc::clone(&state.rows), move || ctx.request_repaint());
    }
    let managed = service
        .as_deref()
        .map(|s| s.managed_modes())
        .unwrap_or_default();

    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.filter.text)
                .hint_text("Search app or address…")
                .desired_width(220.0),
        );
        ui.checkbox(&mut state.filter.only_managed, "Only managed apps");
        ui.checkbox(&mut state.filter.only_internet, "Only internet");
        egui::ComboBox::new("state_filter", "State")
            .selected_text(state.filter.state.label())
            .show_ui(ui, |ui| {
                for s in StateFilter::ALL {
                    let r = ui.selectable_value(&mut state.filter.state, s, s.label());
                    if s == StateFilter::Other {
                        r.on_hover_text("Other TCP states, and UDP (which has no state)");
                    }
                }
            });
    });
    ui.separator();

    let guard = state
        .rows
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let rows = filter(&guard, &state.filter, &managed);
    if rows.is_empty() {
        ui.label(if guard.is_empty() {
            "Loading connections…"
        } else {
            "No connections match your filters."
        });
        return;
    }

    let line = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
    // Add requests are applied after the table, so the rows lock is not held during the call.
    let mut to_add: Option<(PathBuf, Mode)> = None;
    TableBuilder::new(ui)
        .striped(true)
        .sense(egui::Sense::click())
        .resizable(true)
        .auto_shrink([false, false])
        .column(Column::initial(160.0).at_least(80.0).clip(true))
        .column(Column::initial(55.0))
        .column(Column::initial(55.0))
        .column(Column::initial(170.0).clip(true))
        .column(Column::initial(170.0).clip(true))
        .column(Column::initial(100.0))
        .column(Column::remainder().at_least(80.0))
        .header(line, |mut h| {
            for name in [
                "App", "PID", "Protocol", "Local", "Remote", "Where", "State",
            ] {
                h.col(|ui| {
                    let r = ui.strong(name);
                    if name == "Remote" {
                        r.on_hover_text(UDP_REMOTE_HELP);
                    }
                });
            }
        })
        .body(|body| {
            body.rows(line, rows.len(), |mut row| {
                let c = rows[row.index()];
                let mode = c
                    .exe
                    .as_ref()
                    .and_then(|p| managed.get(&path_key(p)).copied());
                let leak = is_leak(c, &managed);
                let cell =
                    |row: &mut egui_extras::TableRow<'_, '_>, text: String, tip: Option<&str>| {
                        row.col(|ui| {
                            let mut t = RichText::new(text);
                            if leak {
                                t = t.color(LEAK_COLOR);
                            }
                            let r = ui.label(t);
                            let tip_text = if leak {
                                mode.map(leak_tooltip)
                            } else {
                                tip.map(str::to_owned)
                            };
                            if let Some(tt) = tip_text {
                                r.on_hover_text(tt);
                            }
                        });
                    };
                let (name, tip) = owner_label(&c.owner, c.exe.as_deref(), &c.services);
                cell(&mut row, name, tip.as_deref());
                cell(&mut row, c.pid.to_string(), None);
                cell(&mut row, proto_text(c.proto).into(), None);
                cell(&mut row, c.local.to_string(), None);
                let udp_tip =
                    (c.remote.is_none() && c.proto == Proto::Udp).then_some(UDP_REMOTE_HELP);
                cell(&mut row, remote_text(c), udp_tip);
                cell(
                    &mut row,
                    c.scope.map_or("—", |s| s.label()).to_string(),
                    None,
                );
                cell(&mut row, c.state.to_string(), None);
                row.response().context_menu(|ui| {
                    file_actions::path_menu_items(ui, c.exe.as_deref(), banners);
                    let add = file_actions::add_menu_state(c.exe.as_deref(), &managed, read_only);
                    if let (Some(m), Some(p)) = (file_actions::add_submenu(ui, &add), &c.exe) {
                        to_add = Some((p.clone(), m));
                    }
                });
            });
        });
    drop(rows);
    drop(guard);

    if let (Some((path, mode)), Some(service)) = (to_add, service) {
        let name = display_name(&path);
        match service.add_app(&path, mode) {
            Ok(()) => push_banner(
                banners,
                BannerKind::Info,
                format!("Added {name} as {}.", mode.label()),
            ),
            Err(e) => push_banner(
                banners,
                BannerKind::Error,
                format!("Could not add {name}: {e}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::process_info::Owner;
    use crate::net::ranges::Scope;
    use std::path::PathBuf;

    fn conn(proto: Proto, remote: Option<&str>) -> Connection {
        Connection {
            pid: 1,
            exe: Some(PathBuf::from(r"C:\a\cam.exe")),
            proto,
            local: "192.168.1.2:5000".parse().unwrap(),
            remote: remote.map(|r| r.parse().unwrap()),
            state: "Established",
            scope: Some(Scope::Internet),
            owner: Owner::Program,
            services: Vec::new(),
        }
    }

    #[test]
    fn leak_tooltip_text() {
        assert_eq!(
            leak_tooltip(Mode::HomeOnly),
            "This app is set to Home network only but still has an internet connection. It probably connected before the rule was added — restart the app."
        );
        assert!(leak_tooltip(Mode::Blocked).contains("set to Blocked but"));
    }

    #[test]
    fn remote_shows_dash_without_address() {
        assert_eq!(remote_text(&conn(Proto::Udp, None)), "—");
        assert_eq!(
            remote_text(&conn(Proto::Tcp, Some("8.8.8.8:443"))),
            "8.8.8.8:443"
        );
    }
}
