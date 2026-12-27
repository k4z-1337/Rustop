use std::path::PathBuf;

use clap::Parser;

use crate::profile::{ConnectionProfile, ProxyKind, RemoteGuardSetting};
use crate::proxy::parse_proxy_uri;

/// Rustop CLI supporting both classic Windows `mstsc.exe` switches (`/v:`, `/f`, `/w:`, `/h:`, `/admin`, `/multimon`, `/edit`, `/prompt`, `/public`, `/restrictedAdmin`, `/remoteGuard`) and standard cross-platform `--flags`.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "rustop",
    version,
    about = "Rustop — Fast, modern, cross-platform RDP client with classic mstsc.exe parity",
    after_help = "Classic mstsc.exe switches are also supported directly:\n  rustop /v:server[:port] [/f] [/w:1920] [/h:1080] [/admin] [/multimon] [/prompt] [/restrictedAdmin] [/remoteGuard] [file.rdp]"
)]
pub struct CliArgs {
    /// Optional `.rdp` connection file to open (or connect directly).
    pub rdp_file: Option<PathBuf>,

    /// Remote computer address (`host` or `host:port`). Classic: `/v:<server[:port]>`.
    #[arg(short = 'v', long = "host", alias = "server")]
    pub host: Option<String>,

    /// Remote port override (default 3389).
    #[arg(short = 'p', long = "port")]
    pub port: Option<u16>,

    /// Username (`user`, `DOMAIN\\user`, or `user@domain`).
    #[arg(short = 'u', long = "user")]
    pub username: Option<String>,

    /// Optional Windows domain.
    #[arg(short = 'd', long = "domain")]
    pub domain: Option<String>,

    /// Load a saved Rustop profile by name or host.
    #[arg(long = "profile")]
    pub profile: Option<String>,

    /// Start in full-screen mode. Classic: `/f`.
    #[arg(short = 'f', long = "fullscreen")]
    pub fullscreen: bool,

    /// Desktop width in pixels. Classic: `/w:<width>`.
    #[arg(short = 'w', long = "width")]
    pub width: Option<u16>,

    /// Desktop height in pixels. Classic: `/h:<height>`.
    #[arg(short = 'H', long = "height")]
    pub height: Option<u16>,

    /// Connect to an administrative (console) session. Classic: `/admin` or `/console`.
    #[arg(long = "admin")]
    pub admin: bool,

    /// Use all local monitors for the remote session. Classic: `/multimon`.
    #[arg(long = "multimon")]
    pub multimon: bool,

    /// Span desktop across monitors. Classic: `/span`.
    #[arg(long = "span")]
    pub span: bool,

    /// Run in public mode (do not save credentials or MRU). Classic: `/public`.
    #[arg(long = "public")]
    pub public_mode: bool,

    /// Always prompt for credentials. Classic: `/prompt`.
    #[arg(long = "prompt")]
    pub prompt: bool,

    /// Open `.rdp` file in launcher editor instead of auto-connecting. Classic: `/edit`.
    #[arg(long = "edit")]
    pub edit: bool,

    /// Connect using Restricted Admin mode. Classic: `/restrictedAdmin`.
    #[arg(long = "restricted-admin")]
    pub restricted_admin: bool,

    /// Connect using Remote Credential Guard. Classic: `/remoteGuard`.
    #[arg(long = "remote-guard")]
    pub remote_guard: bool,

    /// Disable NLA / CredSSP (use TLS/standard RDP auth).
    #[arg(long = "no-nla")]
    pub no_nla: bool,

    /// Connect through a proxy URI (`socks5://[user:pass@]host:port`, `socks4://...`, `http://...`, `https://...`).
    #[arg(long = "proxy")]
    pub proxy: Option<String>,

    /// Automatically start connecting immediately on launch.
    #[arg(long = "connect")]
    pub auto_connect: bool,

    /// List saved Rustop profiles and exit.
    #[arg(long = "list-profiles")]
    pub list_profiles: bool,
}

impl CliArgs {
    /// Parses `std::env::args()`, translating classic Windows `mstsc.exe` `/switch` syntax seamlessly.
    pub fn parse_mstsc_compatible() -> Self {
        let normalized = normalize_mstsc_args(std::env::args());
        Self::parse_from(normalized)
    }

    /// Parses from an explicit argument iterator (used in tests).
    pub fn parse_from_mstsc<I, T>(args: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let normalized = normalize_mstsc_args(args.into_iter().map(Into::into));
        Self::parse_from(normalized)
    }

    /// Applies CLI overrides onto a `ConnectionProfile`.
    pub fn apply_to_profile(&self, profile: &mut ConnectionProfile) {
        if let Some(host) = &self.host {
            profile.general.computer = host.clone();
        }
        if let Some(port) = self.port {
            profile.general.port = port;
        }
        if let Some(user) = &self.username {
            profile.general.username = user.clone();
        }
        if let Some(domain) = &self.domain {
            profile.general.domain = domain.clone();
        }
        if self.fullscreen {
            profile.display.fullscreen = true;
        }
        if let Some(w) = self.width {
            profile.display.width = w;
            profile.display.fullscreen = false;
        }
        if let Some(h) = self.height {
            profile.display.height = h;
            profile.display.fullscreen = false;
        }
        if self.admin {
            profile.advanced.admin_session = true;
        }
        if self.multimon || self.span {
            profile.display.use_all_monitors = true;
        }
        if self.public_mode {
            profile.general.save_credentials = false;
        }
        if self.prompt {
            profile.general.always_prompt_credentials = true;
        }
        if self.restricted_admin {
            profile.advanced.restricted_admin = true;
        }
        if self.remote_guard {
            profile.advanced.remote_guard = RemoteGuardSetting::Negotiate;
        }
        if self.no_nla {
            profile.advanced.enable_nla = false;
        }
        if let Some(raw_proxy) = &self.proxy
            && let Some(parsed) = parse_proxy_uri(raw_proxy)
        {
            profile.advanced.proxy.kind = parsed.kind.unwrap_or(ProxyKind::Socks5);
            profile.advanced.proxy.host = parsed.host;
            if let Some(p) = parsed.port {
                profile.advanced.proxy.port = p;
            } else {
                profile.advanced.proxy.port = profile.advanced.proxy.kind.default_port();
            }
            if let Some(u) = parsed.username {
                profile.advanced.proxy.username = u;
            }
        }
    }

    /// Extracts any inline password embedded in `--proxy scheme://user:pass@host:port`.
    pub fn proxy_password(&self) -> Option<String> {
        self.proxy
            .as_deref()
            .and_then(parse_proxy_uri)
            .and_then(|p| p.password)
    }

    /// Returns whether Rustop should start connecting right away (matches `mstsc /v:...` and `mstsc file.rdp` unless `/edit` is given).
    pub fn should_auto_connect(&self) -> bool {
        if self.edit {
            return false;
        }
        self.auto_connect
            || self.host.is_some()
            || self.rdp_file.is_some()
            || self.profile.is_some()
    }
}

/// Converts classic Windows `mstsc.exe` `/flag` and `/flag:value` arguments into `--flag` form
/// while preserving Unix filesystem paths like `/home/user/server.rdp`.
pub fn normalize_mstsc_args<I>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let mut out = Vec::new();
    let mut iter = args.into_iter();
    if let Some(bin) = iter.next() {
        out.push(bin);
    }

    for arg in iter {
        if !arg.starts_with('/') {
            out.push(arg);
            continue;
        }

        // Preserve real Unix file paths (e.g. /home/alice/work.rdp)
        if arg.ends_with(".rdp") || arg.ends_with(".RDP") {
            out.push(arg);
            continue;
        }

        let lower = arg.to_ascii_lowercase();
        if let Some(val) = strip_prefix_ci(&arg, "/v:") {
            out.push("--host".to_owned());
            out.push(val.to_owned());
        } else if let Some(val) = strip_prefix_ci(&arg, "/u:") {
            out.push("--user".to_owned());
            out.push(val.to_owned());
        } else if let Some(val) = strip_prefix_ci(&arg, "/w:") {
            out.push("--width".to_owned());
            out.push(val.to_owned());
        } else if let Some(val) = strip_prefix_ci(&arg, "/h:") {
            out.push("--height".to_owned());
            out.push(val.to_owned());
        } else if let Some(val) = strip_prefix_ci(&arg, "/edit:") {
            out.push("--edit".to_owned());
            out.push(val.to_owned());
        } else {
            match lower.as_str() {
                "/f" => out.push("--fullscreen".to_owned()),
                "/admin" | "/console" => out.push("--admin".to_owned()),
                "/multimon" => out.push("--multimon".to_owned()),
                "/span" => out.push("--span".to_owned()),
                "/public" => out.push("--public".to_owned()),
                "/prompt" => out.push("--prompt".to_owned()),
                "/edit" => out.push("--edit".to_owned()),
                "/restrictedadmin" => out.push("--restricted-admin".to_owned()),
                "/remoteguard" => out.push("--remote-guard".to_owned()),
                "/?" => out.push("--help".to_owned()),
                _ => out.push(arg),
            }
        }
    }
    out
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_classic_mstsc_switches() {
        let cli = CliArgs::parse_from_mstsc([
            "rustop",
            "/v:10.0.0.5:3390",
            "/f",
            "/admin",
            "/multimon",
            "/prompt",
            "/restrictedAdmin",
            "/remoteGuard",
        ]);
        assert_eq!(cli.host.as_deref(), Some("10.0.0.5:3390"));
        assert!(cli.fullscreen);
        assert!(cli.admin);
        assert!(cli.multimon);
        assert!(cli.prompt);
        assert!(cli.restricted_admin);
        assert!(cli.remote_guard);
        assert!(cli.should_auto_connect());
    }

    #[test]
    fn parses_edit_with_rdp_file_without_autoconnect() {
        let cli = CliArgs::parse_from_mstsc(["rustop", "/edit", "/home/alice/dev.rdp"]);
        assert!(cli.edit);
        assert_eq!(cli.rdp_file, Some(PathBuf::from("/home/alice/dev.rdp")));
        assert!(!cli.should_auto_connect());
    }

    #[test]
    fn parses_dimensions_overrides() {
        let cli = CliArgs::parse_from_mstsc(["rustop", "/v:lab.local", "/w:1600", "/h:900"]);
        let mut profile = ConnectionProfile::default();
        cli.apply_to_profile(&mut profile);
        assert_eq!(profile.general.computer, "lab.local");
        assert_eq!(profile.display.width, 1600);
        assert_eq!(profile.display.height, 900);
        assert!(!profile.display.fullscreen);
    }

    #[test]
    fn parses_proxy_uri_cli_override() {
        let cli = CliArgs::parse_from_mstsc([
            "rustop",
            "/v:10.1.2.3:3389",
            "--proxy",
            "socks5://alice:s3cr%40t@127.0.0.1:1080",
        ]);
        let mut profile = ConnectionProfile::default();
        cli.apply_to_profile(&mut profile);
        assert_eq!(profile.advanced.proxy.kind, ProxyKind::Socks5);
        assert_eq!(profile.advanced.proxy.host, "127.0.0.1");
        assert_eq!(profile.advanced.proxy.port, 1080);
        assert_eq!(profile.advanced.proxy.username, "alice");
        assert_eq!(cli.proxy_password().as_deref(), Some("s3cr@t"));
    }
}
