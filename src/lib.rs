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
pub mod session;
pub mod ui;
pub mod win_hook;
pub mod wireguard;
pub mod wol;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
