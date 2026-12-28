pub mod assets;
pub mod certs;
pub mod cli;
pub mod credentials;
pub mod jumplist;
pub mod keymap;
pub mod lock;
pub mod privacy;
pub mod profile;
pub mod rdp_file;
pub mod recorder;
pub mod session;
pub mod snippets;
pub mod ssh_tunnel;
pub mod tray;
pub mod ui;
pub mod vault;
pub mod watchdog;
pub mod win_hook;
pub mod wireguard;
pub mod wol;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
