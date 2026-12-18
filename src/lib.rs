//! Easy Block: simple per-app network permissions for Windows.

pub mod elevation;
pub mod firewall;
pub mod model;
pub mod monitor;
pub mod net;
pub mod service;
pub mod settings;

/// Starts the GUI.
pub fn run() -> anyhow::Result<()> {
    eframe::run_ui_native(
        "Easy Block",
        eframe::NativeOptions::default(),
        |_ui, _frame| {},
    )
    .map_err(|e| anyhow::anyhow!("failed to run window: {e}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn crate_builds() {}
}
