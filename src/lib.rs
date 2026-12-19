//! Easy Block: simple per-app network permissions for Windows.

pub mod app;
pub mod elevation;
pub mod firewall;
pub mod logging;
pub mod model;
pub mod monitor;
pub mod net;
pub mod service;
pub mod settings;
pub mod ui;

/// Starts the GUI.
pub fn run() -> anyhow::Result<()> {
    logging::init(&settings::default_dir());
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([900.0, 600.0])
            .with_min_inner_size([700.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Easy Block",
        options,
        Box::new(|_cc| Ok(Box::new(app::EasyBlockApp::new()))),
    )
    .map_err(|e| anyhow::anyhow!("failed to run window: {e}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn crate_builds() {}
}
