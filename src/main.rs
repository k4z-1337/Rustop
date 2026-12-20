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

    // Initialize Windows OLE STA on the main UI thread before eframe/WinClipboard run
    #[cfg(windows)]
    {
        let _ = unsafe { windows::Win32::System::Ole::OleInitialize(None) };
    }

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Rustop — Remote Desktop Connection")
            .with_inner_size([920.0, 620.0])
            .with_min_inner_size([560.0, 380.0]),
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
        .with(filter)
        .with(tracing_subscriber::fmt::layer().compact())
        .try_init();
}
