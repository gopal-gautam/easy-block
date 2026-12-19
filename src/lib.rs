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
pub mod single_instance;
pub mod ui;

/// Starts the GUI.
pub fn run() -> anyhow::Result<()> {
    // Two instances would each hold their own list and delete each other's rules.
    let Some(_instance) = single_instance::acquire("Global\\EasyBlock")? else {
        use windows::core::w;
        use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};
        // SAFETY: plain FFI call with static strings and no owner window.
        unsafe {
            MessageBoxW(
                None,
                w!("Easy Block is already running."),
                w!("Easy Block"),
                MB_OK | MB_ICONINFORMATION,
            );
        }
        return Ok(());
    };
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
