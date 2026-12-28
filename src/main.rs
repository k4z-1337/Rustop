#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

use anyhow::Context;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

use rustop::cli::CliArgs;
use rustop::profile::ProfileStore;
use rustop::ui::RustopApp;

fn main() -> anyhow::Result<()> {
    init_logging();

    let cli = CliArgs::parse_mstsc_compatible();

    if cli.list_profiles {
        let store = ProfileStore::load_default();
        if store.profiles.is_empty() {
            println!("No saved Rustop profiles.");
        } else {
            for p in &store.profiles {
                let star = if p.favorite { "*" } else { " " };
                println!(
                    "{star} {:<24} {} ({})",
                    p.display_title(),
                    p.general.display_address(),
                    p.group
                );
            }
        }
        return Ok(());
    }

    // Initialize Windows OLE STA & explicit AppUserModelID before creating window so
    // WinClipboard and the Windows Taskbar Jump List attach reliably to pinned/active icons.
    rustop::jumplist::init_app_user_model_id();
    #[cfg(windows)]
    {
        let _ = unsafe { windows::Win32::System::Ole::OleInitialize(None) };
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Rustop")
        .with_inner_size([476.0, 266.0])
        .with_min_inner_size([460.0, 250.0]);
    if let Some(icon) = rustop::assets::window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Rustop",
        native_options,
        Box::new(move |cc| {
            let app = RustopApp::new(cc, cli)?;
            Ok(Box::new(app))
        }),
    )
    .map_err(|err| anyhow::anyhow!("Rustop GUI error: {err}"))
    .context("failed to launch Rustop window")
}

fn init_logging() {
    let filter = EnvFilter::try_from_env("RUSTOP_LOG")
        .or_else(|_| EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| EnvFilter::new("warn,rustop=info"));

    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .compact()
                .with_filter(filter),
        )
        .with(rustop::session::audio_input_monitor_layer())
        .try_init();
}
