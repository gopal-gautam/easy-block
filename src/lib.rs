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
    eframe::run_native(
        "Easy Block",
        native_options(),
        Box::new(|_cc| Ok(Box::new(app::EasyBlockApp::new()))),
    )
    .map_err(|e| anyhow::anyhow!("failed to run window: {e}"))
}

/// Window options. Graphics use DirectX 12 with OpenGL as fallback, never Vulkan:
/// some older Intel Vulkan drivers (igvk64.dll) crash before the window appears.
/// Setting the `WGPU_BACKEND` environment variable still overrides this.
pub fn native_options() -> eframe::NativeOptions {
    use eframe::egui_wgpu::{wgpu::Backends, WgpuSetupCreateNew};

    let mut setup = WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends =
        Backends::from_env().unwrap_or(Backends::DX12 | Backends::GL);

    let icon =
        eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon/easy-block-256.png"))
            .expect("the bundled window icon is a valid PNG");

    let mut options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([900.0, 600.0])
            .with_min_inner_size([700.0, 420.0])
            .with_icon(std::sync::Arc::new(icon)),
        ..Default::default()
    };
    options.wgpu_options.wgpu_setup = setup.into();
    options
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui_wgpu::{wgpu::Backends, WgpuSetup};

    #[test]
    fn default_graphics_backends_exclude_vulkan() {
        std::env::remove_var("WGPU_BACKEND");
        let WgpuSetup::CreateNew(setup) = native_options().wgpu_options.wgpu_setup else {
            panic!("expected a CreateNew wgpu setup");
        };
        let backends = setup.instance_descriptor.backends;
        assert!(!backends.contains(Backends::VULKAN));
        assert!(backends.contains(Backends::DX12));
        assert!(backends.contains(Backends::GL));
    }

    #[test]
    fn native_options_has_window_icon() {
        let icon = native_options()
            .viewport
            .icon
            .expect("window icon should be set");
        assert_eq!((icon.width, icon.height), (256, 256));
    }
}
