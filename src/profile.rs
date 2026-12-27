use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Standard `mstsc.exe` display resolution presets (from 640x480 up to 4K + Full Screen).
pub const RESOLUTION_PRESETS: &[(u16, u16, &str)] = &[
    (640, 480, "640 x 480"),
    (800, 600, "800 x 600"),
    (1024, 768, "1024 x 768"),
    (1280, 720, "1280 x 720 (HD)"),
    (1280, 800, "1280 x 800"),
    (1280, 1024, "1280 x 1024"),
    (1366, 768, "1366 x 768"),
    (1440, 900, "1440 x 900"),
    (1600, 900, "1600 x 900"),
    (1680, 1050, "1680 x 1050"),
    (1920, 1080, "1920 x 1080 (Full HD)"),
    (1920, 1200, "1920 x 1200"),
    (2560, 1440, "2560 x 1440 (QHD)"),
    (3840, 2160, "3840 x 2160 (4K UHD)"),
];

/// Supported HiDPI scale factors matching Windows Display Scaling.
pub const SCALE_FACTORS: &[u32] = &[100, 125, 150, 175, 200, 250, 300];

/// Classic `mstsc.exe` color depth options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ColorDepth {
    HighColor15 = 15,
    HighColor16 = 16,
    TrueColor24 = 24,
    #[default]
    HighestQuality32 = 32,
}

impl ColorDepth {
    pub const ALL: &'static [Self] = &[
        Self::HighColor15,
        Self::HighColor16,
        Self::TrueColor24,
        Self::HighestQuality32,
    ];

    pub fn bits(self) -> u32 {
        match self {
            Self::HighColor15 => 15,
            Self::HighColor16 => 16,
            Self::TrueColor24 => 24,
            Self::HighestQuality32 => 32,
        }
    }

    pub fn from_bits(bits: u32) -> Self {
        match bits {
            15 => Self::HighColor15,
            16 => Self::HighColor16,
            24 => Self::TrueColor24,
            _ => Self::HighestQuality32,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::HighColor15 => "High Color (15 bit)",
            Self::HighColor16 => "High Color (16 bit)",
            Self::TrueColor24 => "True Color (24 bit)",
            Self::HighestQuality32 => "Highest Quality (32 bit)",
        }
    }
}

/// Remote audio playback destination (`audiomode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AudioPlaybackSetting {
    #[default]
    PlayOnThisComputer,
    PlayOnRemoteComputer,
    DoNotPlay,
}

impl AudioPlaybackSetting {
    pub const ALL: &'static [Self] = &[
        Self::PlayOnThisComputer,
        Self::PlayOnRemoteComputer,
        Self::DoNotPlay,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::PlayOnThisComputer => "Play on this computer",
            Self::PlayOnRemoteComputer => "Play on remote computer",
            Self::DoNotPlay => "Do not play",
        }
    }

    pub fn rdp_value(self) -> i64 {
        match self {
            Self::PlayOnThisComputer => 0,
            Self::PlayOnRemoteComputer => 1,
            Self::DoNotPlay => 2,
        }
    }

    pub fn from_rdp_value(v: i64) -> Self {
        match v {
            1 => Self::PlayOnRemoteComputer,
            2 => Self::DoNotPlay,
            _ => Self::PlayOnThisComputer,
        }
    }
}

/// RDPSND audio quality setting (`audioqualitymode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AudioQualitySetting {
    Dynamic,
    Medium,
    #[default]
    High,
}

impl AudioQualitySetting {
    pub const ALL: &'static [Self] = &[Self::Dynamic, Self::Medium, Self::High];

    pub fn label(self) -> &'static str {
        match self {
            Self::Dynamic => "Dynamic (adaptive)",
            Self::Medium => "Medium",
            Self::High => "High (uncompressed / best)",
        }
    }

    pub fn rdp_value(self) -> i64 {
        match self {
            Self::Dynamic => 0,
            Self::Medium => 1,
            Self::High => 2,
        }
    }

    pub fn from_rdp_value(v: i64) -> Self {
        match v {
            0 => Self::Dynamic,
            1 => Self::Medium,
            _ => Self::High,
        }
    }
}

/// Classic `mstsc.exe` keyboard hook behavior (`keyboardhook`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum KeyboardHookMode {
    OnThisComputer,
    OnRemoteComputer,
    #[default]
    OnlyWhenFullscreen,
}

impl KeyboardHookMode {
    pub const ALL: &'static [Self] = &[
        Self::OnThisComputer,
        Self::OnRemoteComputer,
        Self::OnlyWhenFullscreen,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::OnThisComputer => "On this computer",
            Self::OnRemoteComputer => "On the remote computer",
            Self::OnlyWhenFullscreen => "Only when using the full screen",
        }
    }

    pub fn rdp_value(self) -> i64 {
        match self {
            Self::OnThisComputer => 0,
            Self::OnRemoteComputer => 1,
            Self::OnlyWhenFullscreen => 2,
        }
    }

    pub fn from_rdp_value(v: i64) -> Self {
        match v {
            0 => Self::OnThisComputer,
            1 => Self::OnRemoteComputer,
            _ => Self::OnlyWhenFullscreen,
        }
    }
}

/// Drive redirection policy (`drivestoredirect`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DriveRedirectMode {
    #[default]
    None,
    AllLocalDrives,
    DynamicDrives,
    CustomFolders,
}

impl DriveRedirectMode {
    pub const ALL: &'static [Self] = &[
        Self::None,
        Self::AllLocalDrives,
        Self::DynamicDrives,
        Self::CustomFolders,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::AllLocalDrives => "All local drives",
            Self::DynamicDrives => "Drives that I plug in later (dynamic)",
            Self::CustomFolders => "Selected local folders only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolder {
    pub name: String,
    pub path: PathBuf,
}

/// Classic `mstsc.exe` Experience connection speed presets (`connection type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ConnectionSpeed {
    #[default]
    AutoDetect,
    Modem56k,
    LowSpeedBroadband,
    Satellite,
    HighSpeedBroadband,
    Wan,
    Lan,
}

impl ConnectionSpeed {
    pub const ALL: &'static [Self] = &[
        Self::AutoDetect,
        Self::Modem56k,
        Self::LowSpeedBroadband,
        Self::Satellite,
        Self::HighSpeedBroadband,
        Self::Wan,
        Self::Lan,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::AutoDetect => "Detect connection quality automatically",
            Self::Modem56k => "Modem (56 kbps)",
            Self::LowSpeedBroadband => "Low-speed broadband (256 kbps - 2 Mbps)",
            Self::Satellite => "Satellite (2 Mbps - 16 Mbps with high latency)",
            Self::HighSpeedBroadband => "High-speed broadband (2 Mbps - 10 Mbps)",
            Self::Wan => "WAN (10 Mbps or higher with high latency)",
            Self::Lan => "LAN (10 Mbps or higher)",
        }
    }

    pub fn rdp_connection_type(self) -> i64 {
        match self {
            Self::Modem56k => 1,
            Self::LowSpeedBroadband => 2,
            Self::Satellite => 3,
            Self::HighSpeedBroadband => 4,
            Self::Wan => 5,
            Self::Lan => 6,
            Self::AutoDetect => 7,
        }
    }

    pub fn from_rdp_connection_type(v: i64) -> Self {
        match v {
            1 => Self::Modem56k,
            2 => Self::LowSpeedBroadband,
            3 => Self::Satellite,
            4 => Self::HighSpeedBroadband,
            5 => Self::Wan,
            6 => Self::Lan,
            _ => Self::AutoDetect,
        }
    }
}

/// Server authentication verification policy (`authentication level`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ServerAuthLevel {
    /// 0: Connect and don't warn me.
    ConnectWithoutWarning = 0,
    /// 1: Do not connect if authentication fails (strict CA check).
    DoNotConnect = 1,
    /// 2: Warn me and let me inspect/trust certificate (default in mstsc.exe).
    #[default]
    WarnMe = 2,
}

impl ServerAuthLevel {
    pub const ALL: &'static [Self] = &[
        Self::ConnectWithoutWarning,
        Self::WarnMe,
        Self::DoNotConnect,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::ConnectWithoutWarning => "Connect and don't warn me",
            Self::WarnMe => "Warn me (recommended)",
            Self::DoNotConnect => "Do not connect (strict CA verification)",
        }
    }

    pub fn rdp_value(self) -> i64 {
        match self {
            Self::ConnectWithoutWarning => 0,
            Self::DoNotConnect => 1,
            Self::WarnMe => 2,
        }
    }

    pub fn from_rdp_value(v: i64) -> Self {
        match v {
            0 => Self::ConnectWithoutWarning,
            1 => Self::DoNotConnect,
            _ => Self::WarnMe,
        }
    }
}

/// Remote Credential Guard setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RemoteGuardSetting {
    #[default]
    Disabled,
    Negotiate,
    KerberosOnly,
    NtlmOnly,
}

impl RemoteGuardSetting {
    pub const ALL: &'static [Self] = &[
        Self::Disabled,
        Self::Negotiate,
        Self::KerberosOnly,
        Self::NtlmOnly,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::Negotiate => "Negotiate (Kerberos + NTLM)",
            Self::KerberosOnly => "Kerberos only",
            Self::NtlmOnly => "NTLM only",
        }
    }
}

/// RD Gateway mode (`gatewayusagemethod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum GatewayMode {
    #[default]
    DoNotUse,
    AutoDetect,
    UseTheseSettings,
}

impl GatewayMode {
    pub const ALL: &'static [Self] = &[Self::DoNotUse, Self::AutoDetect, Self::UseTheseSettings];

    pub fn label(self) -> &'static str {
        match self {
            Self::DoNotUse => "Do not use an RD Gateway server",
            Self::AutoDetect => "Automatically detect RD Gateway server settings",
            Self::UseTheseSettings => "Use these RD Gateway server settings",
        }
    }
}

/// Fit/Scaling mode in the active RDP viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ScalingMode {
    /// Dynamically notify remote desktop of window resizes over MS-RDPEDISP.
    #[default]
    DynamicResize,
    /// Stretch/fit remote desktop cleanly to window preserving aspect ratio.
    FitToWindow,
    /// Native 1:1 pixels with scrollbars if remote is larger than window.
    NativeOneToOne,
}

impl ScalingMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::DynamicResize => "Dynamic Resize",
            Self::FitToWindow => "Fit Window",
            Self::NativeOneToOne => "1:1 Pixels",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralSettings {
    /// Hostname or IP, optionally with `:port` (e.g. `192.168.1.50` or `srv.local:3390`).
    pub computer: String,
    /// Fallback port when `computer` doesn't include an explicit `:port`.
    pub port: u16,
    /// Username (`user`, `DOMAIN\user`, or `user@domain`).
    pub username: String,
    /// Optional explicit domain.
    pub domain: String,
    /// Save password securely in the OS Keyring (never written to profile files).
    pub save_credentials: bool,
    /// Always prompt for credentials before connecting (`/prompt`).
    pub always_prompt_credentials: bool,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        Self {
            computer: String::new(),
            port: 3389,
            username: String::new(),
            domain: String::new(),
            save_credentials: true,
            always_prompt_credentials: false,
        }
    }
}

impl GeneralSettings {
    /// Parses `computer` into `(host, port)`, properly handling IPv4, IPv6 (`[::1]:3389`), and hostnames.
    pub fn resolved_host_port(&self) -> (String, u16) {
        let raw = self.computer.trim();
        if raw.is_empty() {
            return (String::new(), self.port);
        }
        // Bracketed IPv6: [2001:db8::1]:3390 or [::1]
        if let Some(rest) = raw.strip_prefix('[')
            && let Some((host, after)) = rest.split_once(']')
        {
            if let Some(port_str) = after.strip_prefix(':')
                && let Ok(port) = port_str.parse::<u16>()
            {
                return (host.to_owned(), port);
            }
            return (host.to_owned(), self.port);
        }
        // Bare IPv6 without port
        if raw.parse::<std::net::Ipv6Addr>().is_ok() {
            return (raw.to_owned(), self.port);
        }
        // host:port
        if let Some((host, port_str)) = raw.rsplit_once(':')
            && !host.contains(':')
            && let Ok(port) = port_str.parse::<u16>()
        {
            return (host.trim().to_owned(), port);
        }
        (raw.to_owned(), self.port)
    }

    /// Formats canonical `host:port` display string (omitting `:3389` when default).
    pub fn display_address(&self) -> String {
        let (host, port) = self.resolved_host_port();
        if host.is_empty() {
            return String::new();
        }
        if host.contains(':') {
            if port == 3389 {
                format!("[{host}]")
            } else {
                format!("[{host}]:{port}")
            }
        } else if port == 3389 {
            host
        } else {
            format!("{host}:{port}")
        }
    }

    /// Splits `DOMAIN\user` if `domain` is empty and username uses backslash notation.
    /// Treats leading `.\user` as a local machine account (empty domain), matching `mstsc.exe`.
    pub fn resolved_user_domain(&self) -> (String, Option<String>) {
        let raw_user = self.username.trim();
        let raw_domain = self.domain.trim();
        if !raw_domain.is_empty() {
            let user_only = raw_user
                .split_once('\\')
                .map_or(raw_user, |(_, u)| u)
                .to_owned();
            return (user_only, Some(raw_domain.to_owned()));
        }
        if let Some((dom, usr)) = raw_user.split_once('\\') {
            if dom == "." || dom.is_empty() {
                return (usr.to_owned(), None);
            }
            return (usr.to_owned(), Some(dom.to_owned()));
        }
        (raw_user.to_owned(), None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DisplaySettings {
    pub fullscreen: bool,
    pub width: u16,
    pub height: u16,
    pub use_all_monitors: bool,
    pub color_depth: ColorDepth,
    pub scale_factor: u32,
    pub scaling_mode: ScalingMode,
    pub display_connection_bar: bool,
    pub pin_connection_bar: bool,
}

impl Default for DisplaySettings {
    fn default() -> Self {
        Self {
            fullscreen: false,
            width: 1920,
            height: 1080,
            use_all_monitors: false,
            color_depth: ColorDepth::HighestQuality32,
            scale_factor: 100,
            scaling_mode: ScalingMode::DynamicResize,
            display_connection_bar: true,
            pin_connection_bar: false,
        }
    }
}

impl DisplaySettings {
    /// Clamps desktop dimensions to valid RDP bounds (even width, 200..=8192).
    pub fn sanitized_dimensions(&self) -> (u16, u16) {
        let w = self.width.clamp(640, 8192) & !1;
        let h = self.height.clamp(480, 8192);
        (w, h)
    }

    /// Returns the index in `RESOLUTION_PRESETS` if matching, or `RESOLUTION_PRESETS.len()` for Full Screen.
    pub fn slider_index(&self) -> usize {
        if self.fullscreen {
            return RESOLUTION_PRESETS.len();
        }
        RESOLUTION_PRESETS
            .iter()
            .position(|(w, h, _)| *w == self.width && *h == self.height)
            .unwrap_or(10) // default 1920x1080
    }

    pub fn apply_slider_index(&mut self, idx: usize) {
        if idx >= RESOLUTION_PRESETS.len() {
            self.fullscreen = true;
        } else {
            self.fullscreen = false;
            let (w, h, _) = RESOLUTION_PRESETS[idx];
            self.width = w;
            self.height = h;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalResourcesSettings {
    pub audio_playback: AudioPlaybackSetting,
    pub audio_quality: AudioQualitySetting,
    pub audio_recording: bool,
    pub keyboard_hook: KeyboardHookMode,
    pub redirect_clipboard: bool,
    pub redirect_printers: bool,
    pub easy_print: bool,
    pub redirect_smartcards: bool,
    pub redirect_ports: bool,
    pub redirect_drives_mode: DriveRedirectMode,
    pub shared_folders: Vec<SharedFolder>,
    pub redirect_pnp_devices: bool,
}

impl Default for LocalResourcesSettings {
    fn default() -> Self {
        Self {
            audio_playback: AudioPlaybackSetting::PlayOnThisComputer,
            audio_quality: AudioQualitySetting::High,
            audio_recording: false,
            keyboard_hook: KeyboardHookMode::OnlyWhenFullscreen,
            redirect_clipboard: true,
            redirect_printers: false,
            easy_print: false,
            redirect_smartcards: false,
            redirect_ports: false,
            redirect_drives_mode: DriveRedirectMode::None,
            shared_folders: Vec::new(),
            redirect_pnp_devices: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExperienceSettings {
    pub connection_speed: ConnectionSpeed,
    pub desktop_background: bool,
    pub font_smoothing: bool,
    pub desktop_composition: bool,
    pub show_window_drag: bool,
    pub menu_window_animation: bool,
    pub visual_styles: bool,
    pub persistent_bitmap_caching: bool,
    pub auto_reconnect: bool,
    pub auto_reconnect_max_attempts: u32,
    pub enable_gfx: bool,
    pub enable_compression: bool,
}

impl Default for ExperienceSettings {
    fn default() -> Self {
        Self {
            connection_speed: ConnectionSpeed::AutoDetect,
            desktop_background: true,
            font_smoothing: true,
            desktop_composition: true,
            show_window_drag: true,
            menu_window_animation: true,
            visual_styles: true,
            persistent_bitmap_caching: true,
            auto_reconnect: true,
            auto_reconnect_max_attempts: 5,
            enable_gfx: true,
            enable_compression: true,
        }
    }
}

impl ExperienceSettings {
    /// Applies the classic `mstsc.exe` visual checkbox defaults when choosing a connection speed preset.
    pub fn apply_speed_preset(&mut self, speed: ConnectionSpeed) {
        self.connection_speed = speed;
        match speed {
            ConnectionSpeed::Modem56k => {
                self.desktop_background = false;
                self.font_smoothing = false;
                self.desktop_composition = false;
                self.show_window_drag = false;
                self.menu_window_animation = false;
                self.visual_styles = false;
            }
            ConnectionSpeed::LowSpeedBroadband => {
                self.desktop_background = false;
                self.font_smoothing = false;
                self.desktop_composition = false;
                self.show_window_drag = false;
                self.menu_window_animation = false;
                self.visual_styles = true;
            }
            ConnectionSpeed::Satellite | ConnectionSpeed::HighSpeedBroadband => {
                self.desktop_background = true;
                self.font_smoothing = true;
                self.desktop_composition = true;
                self.show_window_drag = false;
                self.menu_window_animation = false;
                self.visual_styles = true;
            }
            ConnectionSpeed::Wan | ConnectionSpeed::Lan | ConnectionSpeed::AutoDetect => {
                self.desktop_background = true;
                self.font_smoothing = true;
                self.desktop_composition = true;
                self.show_window_drag = true;
                self.menu_window_animation = true;
                self.visual_styles = true;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewaySettings {
    pub mode: GatewayMode,
    pub hostname: String,
    pub bypass_local: bool,
    pub use_same_credentials: bool,
    pub username: String,
    pub domain: String,
    pub use_rpch: bool,
}

impl Default for GatewaySettings {
    fn default() -> Self {
        Self {
            mode: GatewayMode::DoNotUse,
            hostname: String::new(),
            bypass_local: true,
            use_same_credentials: true,
            username: String::new(),
            domain: String::new(),
            use_rpch: false,
        }
    }
}

/// Supported outbound proxy protocols for tunneling RDP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProxyKind {
    /// Direct TCP connection (no proxy).
    #[default]
    None,
    /// SOCKS5 proxy (RFC 1928 / RFC 1929 auth + remote DNS resolution).
    Socks5,
    /// SOCKS4 / SOCKS4a proxy (supports IPv4 & remote DNS hostnames).
    Socks4,
    /// HTTP CONNECT tunnel proxy (RFC 9110 + Basic Proxy-Authorization).
    Http,
    /// HTTPS CONNECT tunnel proxy (TLS-encrypted connection to proxy + HTTP CONNECT).
    Https,
}

impl ProxyKind {
    pub const ALL: &'static [Self] = &[
        Self::None,
        Self::Socks5,
        Self::Socks4,
        Self::Http,
        Self::Https,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::None => "None (Direct)",
            Self::Socks5 => "SOCKS5",
            Self::Socks4 => "SOCKS4 / 4a",
            Self::Http => "HTTP (CONNECT)",
            Self::Https => "HTTPS (TLS CONNECT)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::None => "Direct",
            Self::Socks5 => "SOCKS5",
            Self::Socks4 => "SOCKS4",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Socks5 | Self::Socks4 => 1080,
            Self::Http => 8080,
            Self::Https => 443,
        }
    }
}

/// Outbound proxy settings for an RDP connection profile.
/// Proxy passwords are NEVER written to disk — they live exclusively in the OS Keyring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxySettings {
    pub kind: ProxyKind,
    /// Proxy server hostname or IP (optionally containing `:port`).
    pub host: String,
    /// Proxy port (defaults to 1080 for SOCKS, 8080 for HTTP, 443 for HTTPS).
    pub port: u16,
    /// Optional proxy username (SOCKS5 / HTTP / HTTPS) or UserID (SOCKS4).
    pub username: String,
    /// For HTTPS proxies only: allow self-signed / untrusted proxy TLS certificates.
    pub accept_invalid_cert: bool,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            kind: ProxyKind::None,
            host: String::new(),
            port: 1080,
            username: String::new(),
            accept_invalid_cert: false,
        }
    }
}

impl ProxySettings {
    /// Returns `true` when proxy tunneling is enabled and a proxy host is configured.
    pub fn is_enabled(&self) -> bool {
        self.kind != ProxyKind::None && !self.host.trim().is_empty()
    }

    /// If the user pasted a full proxy string directly into `host` (e.g.
    /// `host:port:user:pass`, `user:pass@host:port`, or `socks5://user:pass@host:1080`),
    /// splits it cleanly into `kind`, `host`, `port`, `username`, and returns any extracted password.
    pub fn normalize_inline_host(&mut self) -> Option<String> {
        let raw = self.host.trim().to_owned();
        if raw.is_empty() {
            return None;
        }
        // Only split when the host clearly contains a scheme, `@`, or provider `host:port:user:pass`
        // (leave bare IPv6 addresses like `::1` untouched!).
        let has_scheme = raw.contains("://");
        let has_at = raw.contains('@');
        let is_four_part = !raw.starts_with('[') && raw.parse::<std::net::Ipv6Addr>().is_err() && {
            let parts: Vec<&str> = raw.splitn(4, ':').collect();
            parts.len() == 4
                && !parts[0].trim().is_empty()
                && parts[1].trim().parse::<u16>().is_ok()
        };

        if !(has_scheme || has_at || is_four_part) {
            return None;
        }

        let parsed = crate::proxy::parse_proxy_uri(&raw)?;
        if let Some(k) = parsed.kind {
            self.kind = k;
        }
        self.host = parsed.host;
        if let Some(p) = parsed.port {
            self.port = p;
        }
        if let Some(u) = parsed.username
            && !u.is_empty()
        {
            self.username = u;
        }
        parsed.password
    }

    /// Resolves `(host, port)` cleanly for IPv4, bracketed IPv6, hostnames, and inline proxy URIs.
    pub fn resolved_host_port(&self) -> (String, u16) {
        let raw = self.host.trim();
        let fallback_port = if self.port == 0 {
            self.kind.default_port()
        } else {
            self.port
        };
        if raw.is_empty() {
            return (String::new(), fallback_port);
        }
        // Handle legacy/inline URIs like `host:port:user:pass`, `user:pass@host:port`, or `http://...`
        let mut copy = self.clone();
        if copy.normalize_inline_host().is_some() || copy.host != self.host {
            let p = if copy.port == 0 {
                fallback_port
            } else {
                copy.port
            };
            return (copy.host, p);
        }
        if let Some(rest) = raw.strip_prefix('[')
            && let Some((host, after)) = rest.split_once(']')
        {
            if let Some(port_str) = after.strip_prefix(':')
                && let Ok(p) = port_str.parse::<u16>()
            {
                return (host.to_owned(), p);
            }
            return (host.to_owned(), fallback_port);
        }
        if raw.matches(':').count() == 1
            && let Some((host, port_str)) = raw.rsplit_once(':')
            && let Ok(p) = port_str.parse::<u16>()
        {
            return (host.trim().to_owned(), p);
        }
        (raw.to_owned(), fallback_port)
    }

    pub fn display_endpoint(&self) -> String {
        let (h, p) = self.resolved_host_port();
        if h.is_empty() {
            String::new()
        } else if h.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{h}]:{p}")
        } else {
            format!("{h}:{p}")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdvancedSettings {
    pub server_auth_level: ServerAuthLevel,
    pub enable_nla: bool,
    pub enable_tls: bool,
    pub admin_session: bool,
    pub restricted_admin: bool,
    pub remote_guard: RemoteGuardSetting,
    pub alternate_shell: String,
    pub shell_working_dir: String,
    pub load_balance_info: String,
    pub vm_id: String,
    pub gateway: GatewaySettings,
    pub proxy: ProxySettings,
    pub connection_timeout_secs: u64,
}

impl Default for AdvancedSettings {
    fn default() -> Self {
        Self {
            server_auth_level: ServerAuthLevel::WarnMe,
            enable_nla: true,
            enable_tls: true,
            admin_session: false,
            restricted_admin: false,
            remote_guard: RemoteGuardSetting::Disabled,
            alternate_shell: String::new(),
            shell_working_dir: String::new(),
            load_balance_info: String::new(),
            vm_id: String::new(),
            gateway: GatewaySettings::default(),
            proxy: ProxySettings::default(),
            connection_timeout_secs: 30,
        }
    }
}

/// A saved or active Rustop connection profile covering 100% of classic `mstsc.exe` plus modern extras.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionProfile {
    pub id: Uuid,
    pub name: String,
    pub group: String,
    pub favorite: bool,
    pub notes: String,
    pub mac_address: String,
    pub last_connected: Option<DateTime<Utc>>,
    pub general: GeneralSettings,
    pub display: DisplaySettings,
    pub local_resources: LocalResourcesSettings,
    pub experience: ExperienceSettings,
    pub advanced: AdvancedSettings,
}

impl Default for ConnectionProfile {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            group: "Default".to_owned(),
            favorite: false,
            notes: String::new(),
            mac_address: String::new(),
            last_connected: None,
            general: GeneralSettings::default(),
            display: DisplaySettings::default(),
            local_resources: LocalResourcesSettings::default(),
            experience: ExperienceSettings::default(),
            advanced: AdvancedSettings::default(),
        }
    }
}

impl ConnectionProfile {
    pub fn display_title(&self) -> String {
        if !self.name.trim().is_empty() {
            self.name.trim().to_owned()
        } else {
            let addr = self.general.display_address();
            if addr.is_empty() {
                "New Connection".to_owned()
            } else {
                addr
            }
        }
    }

    pub fn duplicate(&self) -> Self {
        let mut copy = self.clone();
        copy.id = Uuid::new_v4();
        copy.name = if self.name.trim().is_empty() {
            format!("{} (Copy)", self.display_title())
        } else {
            format!("{} (Copy)", self.name.trim())
        };
        copy.last_connected = None;
        copy
    }
}

/// User interface theme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemePreference {
    Dark,
    #[default]
    Light,
}

/// Persisted Rustop application configuration & saved connection profiles.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileStore {
    pub version: u32,
    pub theme: ThemePreference,
    pub show_profiles_sidebar: bool,
    /// OS-level screen-capture / screenshare protection (hides/blacks out window in OBS/Discord/Zoom/screenshots).
    pub protect_from_capture: bool,
    /// Masks IP addresses, hostnames, and usernames in the UI (Streamer Mode).
    pub mask_addresses: bool,
    pub recent_computers: Vec<String>,
    pub profiles: Vec<ConnectionProfile>,
}

impl Default for ProfileStore {
    fn default() -> Self {
        Self {
            version: 1,
            theme: ThemePreference::Dark,
            show_profiles_sidebar: true,
            protect_from_capture: false,
            mask_addresses: false,
            recent_computers: Vec::new(),
            profiles: Vec::new(),
        }
    }
}

impl ProfileStore {
    /// Returns the OS-appropriate config directory for Rustop.
    pub fn config_dir() -> PathBuf {
        if let Some(proj) = ProjectDirs::from("io", "rustop", "Rustop") {
            proj.config_dir().to_path_buf()
        } else {
            PathBuf::from(".rustop")
        }
    }

    /// Returns the OS-appropriate cache directory (used for persistent EGFX bitmap cache).
    pub fn cache_dir() -> PathBuf {
        if let Some(proj) = ProjectDirs::from("io", "rustop", "Rustop") {
            proj.cache_dir().to_path_buf()
        } else {
            PathBuf::from(".rustop-cache")
        }
    }

    pub fn default_file_path() -> PathBuf {
        Self::config_dir().join("profiles.toml")
    }

    pub fn load_default() -> Self {
        let path = Self::default_file_path();
        Self::load_from(&path).unwrap_or_default()
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read profiles file {}", path.display()))?;
        let store: Self = toml::from_str(&text)
            .with_context(|| format!("failed to parse profiles file {}", path.display()))?;
        Ok(store)
    }

    pub fn save_default(&self) -> Result<()> {
        self.save_to(&Self::default_file_path())
    }

    /// Atomically persists the profile store (write to temp sibling, then rename).
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create config dir {}", parent.display()))?;
        }
        let body = toml::to_string_pretty(self).context("failed to serialize profiles")?;
        let tmp = path.with_extension(format!("{}.toml.tmp", std::process::id()));
        fs::write(&tmp, body)
            .with_context(|| format!("failed to write temp profiles file {}", tmp.display()))?;
        fs::rename(&tmp, path)
            .with_context(|| format!("failed to replace profiles file {}", path.display()))?;
        Ok(())
    }

    /// Inserts or updates a profile by its UUID.
    pub fn upsert_profile(&mut self, profile: ConnectionProfile) {
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile;
        } else {
            self.profiles.push(profile);
        }
    }

    pub fn remove_profile(&mut self, id: Uuid) -> Option<ConnectionProfile> {
        self.profiles
            .iter()
            .position(|p| p.id == id)
            .map(|idx| self.profiles.remove(idx))
    }

    /// Finds a saved profile by exact UUID, profile name, or host address.
    pub fn find_by_name_or_host(&self, query: &str) -> Option<&ConnectionProfile> {
        let q = query.trim();
        if q.is_empty() {
            return None;
        }
        if let Ok(uid) = Uuid::parse_str(q)
            && let Some(found) = self.profiles.iter().find(|p| p.id == uid)
        {
            return Some(found);
        }
        self.profiles.iter().find(|p| {
            p.name.eq_ignore_ascii_case(q)
                || p.general.computer.eq_ignore_ascii_case(q)
                || p.general.display_address().eq_ignore_ascii_case(q)
        })
    }

    /// Finds an existing profile matching a normalized `(host, port)` endpoint.
    pub fn find_by_host_port(&self, host: &str, port: u16) -> Option<&ConnectionProfile> {
        let target_host = host.trim();
        if target_host.is_empty() {
            return None;
        }
        self.profiles.iter().find(|p| {
            let (h, prt) = p.general.resolved_host_port();
            prt == port && h.eq_ignore_ascii_case(target_host)
        })
    }

    /// Returns the most recently connected profile (classic `mstsc.exe` last-machine autofill),
    /// falling back to the first saved profile if none have a `last_connected` timestamp yet.
    pub fn last_connected_profile(&self) -> Option<&ConnectionProfile> {
        self.profiles
            .iter()
            .filter(|p| p.last_connected.is_some())
            .max_by_key(|p| p.last_connected)
            .or_else(|| self.profiles.first())
    }

    pub fn record_recent_computer(&mut self, computer: &str) {
        let trimmed = computer.trim();
        if trimmed.is_empty() {
            return;
        }
        self.recent_computers
            .retain(|c| !c.eq_ignore_ascii_case(trimmed));
        self.recent_computers.insert(0, trimmed.to_owned());
        self.recent_computers.truncate(20);
    }

    /// Records a connection attempt/success, auto-persisting the profile so startup autofill,
    /// saved username, and OS Keyring "Remember me" credentials survive across restarts even
    /// if the user never manually opened Options -> Save Profile.
    ///
    /// Returns the canonical profile `Uuid` stored in `self.profiles`.
    pub fn record_connection(&mut self, profile: &ConnectionProfile) -> Uuid {
        self.record_recent_computer(&profile.general.computer);
        let (host, port) = profile.general.resolved_host_port();
        if host.is_empty() {
            return profile.id;
        }

        let now = Some(Utc::now());
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.id == profile.id) {
            let preserved_name = if profile.name.trim().is_empty() {
                existing.name.clone()
            } else {
                profile.name.clone()
            };
            let preserved_fav = existing.favorite || profile.favorite;
            *existing = profile.clone();
            existing.name = if preserved_name.trim().is_empty() {
                existing.display_title()
            } else {
                preserved_name
            };
            existing.favorite = preserved_fav;
            existing.last_connected = now;
            return existing.id;
        }

        if let Some(existing) = self.profiles.iter_mut().find(|p| {
            let (h, prt) = p.general.resolved_host_port();
            prt == port && h.eq_ignore_ascii_case(&host)
        }) {
            let canonical_id = existing.id;
            let preserved_name = if profile.name.trim().is_empty() {
                existing.name.clone()
            } else {
                profile.name.clone()
            };
            let preserved_fav = existing.favorite || profile.favorite;
            *existing = profile.clone();
            existing.id = canonical_id;
            existing.name = if preserved_name.trim().is_empty() {
                existing.display_title()
            } else {
                preserved_name
            };
            existing.favorite = preserved_fav;
            existing.last_connected = now;
            return canonical_id;
        }

        let mut saved = profile.clone();
        if saved.name.trim().is_empty() {
            saved.name = saved.display_title();
        }
        saved.last_connected = now;
        let id = saved.id;
        self.profiles.push(saved);
        id
    }

    pub fn mark_connected(&mut self, profile_id: Uuid, computer: &str) {
        self.record_recent_computer(computer);
        if let Some(p) = self.profiles.iter_mut().find(|p| p.id == profile_id) {
            p.last_connected = Some(Utc::now());
        }
    }

    /// Removes all saved profiles, recent computer history, and cached EGFX bitmap files
    /// while preserving the user's UI appearance & privacy toggles.
    pub fn clear_all_stored_connections(&mut self) {
        self.profiles.clear();
        self.recent_computers.clear();
        let cache_dir = Self::cache_dir();
        if let Ok(entries) = fs::read_dir(cache_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("bin") {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn host_port_parsing_handles_ipv4_ipv6_and_hostnames() {
        let mut g = GeneralSettings {
            computer: "192.168.1.10".into(),
            port: 3389,
            ..Default::default()
        };
        assert_eq!(g.resolved_host_port(), ("192.168.1.10".into(), 3389));

        g.computer = "myserver.local:3390".into();
        assert_eq!(g.resolved_host_port(), ("myserver.local".into(), 3390));

        g.computer = "[::1]:4444".into();
        assert_eq!(g.resolved_host_port(), ("::1".into(), 4444));

        g.computer = "2001:db8::1".into();
        assert_eq!(g.resolved_host_port(), ("2001:db8::1".into(), 3389));
    }

    #[test]
    fn user_domain_split_works() {
        let g = GeneralSettings {
            username: "CORP\\alice".into(),
            domain: String::new(),
            ..Default::default()
        };
        assert_eq!(
            g.resolved_user_domain(),
            ("alice".into(), Some("CORP".into()))
        );

        let g2 = GeneralSettings {
            username: "alice@corp.local".into(),
            domain: String::new(),
            ..Default::default()
        };
        assert_eq!(g2.resolved_user_domain(), ("alice@corp.local".into(), None));

        let g3 = GeneralSettings {
            username: ".\\Administrator".into(),
            domain: String::new(),
            ..Default::default()
        };
        assert_eq!(g3.resolved_user_domain(), ("Administrator".into(), None));
    }

    #[test]
    fn profile_store_atomic_roundtrip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.toml");
        let mut store = ProfileStore::default();
        let mut p = ConnectionProfile {
            name: "Prod Jump Box".into(),
            favorite: true,
            ..Default::default()
        };
        p.general.computer = "jump.example.com:3399".into();
        p.general.username = "admin".into();
        store.upsert_profile(p.clone());
        store.record_recent_computer("jump.example.com:3399");
        store.save_to(&path).unwrap();

        let loaded = ProfileStore::load_from(&path).unwrap();
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.profiles[0].id, p.id);
        assert_eq!(loaded.profiles[0].name, "Prod Jump Box");
        assert!(loaded.profiles[0].favorite);
        assert_eq!(loaded.recent_computers, vec!["jump.example.com:3399"]);
    }

    #[test]
    fn record_connection_auto_persists_reuses_uuid_and_selects_most_recent() {
        let mut store = ProfileStore::default();

        let mut host_a = ConnectionProfile::default();
        host_a.general.computer = "10.0.0.10".into();
        host_a.general.username = "admin".into();
        let id_a = store.record_connection(&host_a);
        assert_eq!(store.profiles.len(), 1);
        assert_eq!(store.last_connected_profile().unwrap().id, id_a);

        // Ensure a distinct timestamp for the second connection
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut host_b = ConnectionProfile::default();
        host_b.general.computer = "10.0.0.20:3390".into();
        host_b.general.username = "ops".into();
        let id_b = store.record_connection(&host_b);
        assert_eq!(store.profiles.len(), 2);
        assert_eq!(store.last_connected_profile().unwrap().id, id_b);

        // Connecting again to host A with a brand-new draft UUID must reuse id_a!
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut host_a_again = ConnectionProfile::default();
        host_a_again.general.computer = "10.0.0.10".into();
        host_a_again.general.username = "Administrator".into();
        assert_ne!(host_a_again.id, id_a);
        let resolved_id = store.record_connection(&host_a_again);
        assert_eq!(resolved_id, id_a);
        assert_eq!(store.profiles.len(), 2);
        let last = store.last_connected_profile().unwrap();
        assert_eq!(last.id, id_a);
        assert_eq!(last.general.username, "Administrator");

        // Clearing stored connections wipes profiles & recents while keeping privacy toggles intact
        store.protect_from_capture = true;
        store.mask_addresses = true;
        store.clear_all_stored_connections();
        assert!(store.profiles.is_empty());
        assert!(store.recent_computers.is_empty());
        assert!(store.protect_from_capture);
        assert!(store.mask_addresses);
    }

    #[test]
    fn proxy_settings_auto_normalizes_inline_credentials_and_hides_password_from_display() {
        let mut px = ProxySettings {
            kind: ProxyKind::Http,
            host: "global.rotgb.example.live:10000:USER513630-zone-custom-session-12345:secret99"
                .into(),
            port: 8080,
            username: String::new(),
            accept_invalid_cert: false,
        };
        assert_eq!(px.display_endpoint(), "global.rotgb.example.live:10000");

        let pw = px.normalize_inline_host();
        assert_eq!(px.host, "global.rotgb.example.live");
        assert_eq!(px.port, 10000);
        assert_eq!(px.username, "USER513630-zone-custom-session-12345");
        assert_eq!(pw.as_deref(), Some("secret99"));
        assert_eq!(px.display_endpoint(), "global.rotgb.example.live:10000");

        let mut px2 = ProxySettings {
            kind: ProxyKind::Socks5,
            host: "alice:pw%401@proxy.lab:1081".into(),
            port: 1080,
            username: String::new(),
            accept_invalid_cert: false,
        };
        assert_eq!(px2.normalize_inline_host().as_deref(), Some("pw@1"));
        assert_eq!(px2.host, "proxy.lab");
        assert_eq!(px2.port, 1081);
        assert_eq!(px2.username, "alice");
    }

    #[test]
    fn find_by_name_or_host_matches_profile_uuid() {
        let mut store = ProfileStore::default();
        let mut p = ConnectionProfile {
            name: "Jump Box".into(),
            ..Default::default()
        };
        p.general.computer = "10.9.8.7".into();
        let id = p.id;
        store.upsert_profile(p);

        assert_eq!(
            store.find_by_name_or_host(&id.to_string()).map(|x| x.id),
            Some(id)
        );
        assert_eq!(
            store.find_by_name_or_host("jump box").map(|x| x.id),
            Some(id)
        );
    }
}
