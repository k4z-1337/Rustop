use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ironrdp_cfg::is_secret_key;
use ironrdp_propertyset::PropertySet;

use crate::profile::{
    AudioPlaybackSetting, AudioQualitySetting, ColorDepth, ConnectionProfile, ConnectionSpeed,
    DriveRedirectMode, GatewayMode, KeyboardHookMode, ScalingMode, ServerAuthLevel, SharedFolder,
};

/// Decodes raw `.rdp` file bytes, seamlessly supporting UTF-8 (with or without BOM)
/// as well as classic Windows `mstsc.exe` UTF-16LE / UTF-16BE files.
pub fn decode_rdp_bytes(bytes: &[u8]) -> Result<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        // UTF-16LE with BOM (classic mstsc.exe Save As format)
        let body = &bytes[2..];
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).context("invalid UTF-16LE in .rdp file")
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        // UTF-16BE with BOM
        let body = &bytes[2..];
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).context("invalid UTF-16BE in .rdp file")
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8(bytes[3..].to_vec()).context("invalid UTF-8 in .rdp file")
    } else {
        String::from_utf8(bytes.to_vec()).context("invalid UTF-8 in .rdp file")
    }
}

/// Imports a standard Windows `.rdp` file from disk into a `ConnectionProfile`.
pub fn import_rdp_file(path: &Path) -> Result<ConnectionProfile> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read .rdp file {}", path.display()))?;
    let text = decode_rdp_bytes(&bytes)?;
    let mut profile = parse_rdp_str(&text);
    if profile.name.is_empty()
        && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
    {
        profile.name = stem.to_owned();
    }
    Ok(profile)
}

/// Parses `.rdp` file contents into a `ConnectionProfile` using `ironrdp-rdpfile`.
pub fn parse_rdp_str(content: &str) -> ConnectionProfile {
    // Strip blank lines and Windows CRLF quirks before handing to ironrdp_rdpfile
    let cleaned: String = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n");

    let parsed = ironrdp_rdpfile::parse(&cleaned);
    profile_from_property_set(&parsed.properties)
}

/// Maps an IronRDP `PropertySet` into a `ConnectionProfile` with full `mstsc.exe` parity.
pub fn profile_from_property_set(ps: &PropertySet) -> ConnectionProfile {
    let mut p = ConnectionProfile::default();

    // General
    if let Some(addr) =
        get_str(ps, "full address").or_else(|| get_str(ps, "alternate full address"))
    {
        p.general.computer = addr.to_owned();
    }
    if let Some(port) = get_int(ps, "server port")
        && (1..=65535).contains(&port)
    {
        p.general.port = port as u16;
    }
    if let Some(user) = get_str(ps, "username") {
        p.general.username = user.to_owned();
    }
    if let Some(domain) = get_str(ps, "domain") {
        p.general.domain = domain.to_owned();
    }
    if let Some(prompt) = get_int(ps, "prompt for credentials") {
        p.general.always_prompt_credentials = prompt != 0;
    }

    // Display
    if let Some(mode) = get_int(ps, "screen mode id") {
        p.display.fullscreen = mode == 2;
    }
    if let Some(w) = get_int(ps, "desktopwidth")
        && (200..=8192).contains(&w)
    {
        p.display.width = w as u16;
    }
    if let Some(h) = get_int(ps, "desktopheight")
        && (200..=8192).contains(&h)
    {
        p.display.height = h as u16;
    }
    if let Some(mm) = get_int(ps, "use multimon") {
        p.display.use_all_monitors = mm != 0;
    }
    if let Some(bpp) = get_int(ps, "session bpp") {
        p.display.color_depth = ColorDepth::from_bits(bpp.max(0) as u32);
    }
    if let Some(scale) = get_int(ps, "desktopscalefactor")
        && (100..=500).contains(&scale)
    {
        p.display.scale_factor = scale as u32;
    }
    if let Some(smart) = get_int(ps, "smart sizing")
        && smart != 0
    {
        p.display.scaling_mode = ScalingMode::FitToWindow;
    }
    if let Some(dyn_res) = get_int(ps, "dynamic resolution") {
        if dyn_res != 0 {
            p.display.scaling_mode = ScalingMode::DynamicResize;
        } else if p.display.scaling_mode == ScalingMode::DynamicResize {
            p.display.scaling_mode = ScalingMode::NativeOneToOne;
        }
    }
    if let Some(bar) = get_int(ps, "displayconnectionbar") {
        p.display.display_connection_bar = bar != 0;
    }
    if let Some(pin) = get_int(ps, "pinconnectionbar") {
        p.display.pin_connection_bar = pin != 0;
    }

    // Local Resources
    if let Some(am) = get_int(ps, "audiomode") {
        p.local_resources.audio_playback = AudioPlaybackSetting::from_rdp_value(am);
    }
    if let Some(aq) = get_int(ps, "audioqualitymode") {
        p.local_resources.audio_quality = AudioQualitySetting::from_rdp_value(aq);
    }
    if let Some(ac) = get_int(ps, "audiocapturemode") {
        p.local_resources.audio_recording = ac != 0;
    }
    if let Some(kh) = get_int(ps, "keyboardhook") {
        p.local_resources.keyboard_hook = KeyboardHookMode::from_rdp_value(kh);
    }
    if let Some(clip) = get_int(ps, "redirectclipboard") {
        p.local_resources.redirect_clipboard = clip != 0;
    }
    if let Some(prn) = get_int(ps, "redirectprinters") {
        p.local_resources.redirect_printers = prn != 0;
    }
    if let Some(sc) = get_int(ps, "redirectsmartcards") {
        p.local_resources.redirect_smartcards = sc != 0;
    }
    if let Some(ports) = get_int(ps, "redirectcomports") {
        p.local_resources.redirect_ports = ports != 0;
    }
    if let Some(drives) = get_str(ps, "drivestoredirect") {
        let trimmed = drives.trim();
        if trimmed.is_empty() {
            p.local_resources.redirect_drives_mode = DriveRedirectMode::None;
        } else if trimmed == "*" {
            p.local_resources.redirect_drives_mode = DriveRedirectMode::AllLocalDrives;
        } else if trimmed.eq_ignore_ascii_case("DynamicDrives") {
            p.local_resources.redirect_drives_mode = DriveRedirectMode::DynamicDrives;
        } else {
            p.local_resources.redirect_drives_mode = DriveRedirectMode::CustomFolders;
            p.local_resources.shared_folders = trimmed
                .split(';')
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DynamicDrives"))
                .map(|entry| {
                    let path = PathBuf::from(entry);
                    let name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(entry)
                        .trim_end_matches(':')
                        .to_owned();
                    SharedFolder { name, path }
                })
                .collect();
        }
    }
    if let Some(pnp) = get_str(ps, "devicestoredirect") {
        p.local_resources.redirect_pnp_devices = !pnp.trim().is_empty();
    }

    // Experience
    if let Some(ct) = get_int(ps, "connection type") {
        p.experience.connection_speed = ConnectionSpeed::from_rdp_connection_type(ct);
    }
    if let Some(v) = get_int(ps, "disable wallpaper") {
        p.experience.desktop_background = v == 0;
    }
    if let Some(v) = get_int(ps, "allow font smoothing") {
        p.experience.font_smoothing = v != 0;
    }
    if let Some(v) = get_int(ps, "allow desktop composition") {
        p.experience.desktop_composition = v != 0;
    }
    if let Some(v) = get_int(ps, "disable full window drag") {
        p.experience.show_window_drag = v == 0;
    }
    if let Some(v) = get_int(ps, "disable menu anims") {
        p.experience.menu_window_animation = v == 0;
    }
    if let Some(v) = get_int(ps, "disable themes") {
        p.experience.visual_styles = v == 0;
    }
    if let Some(v) = get_int(ps, "bitmapcachepersistenable") {
        p.experience.persistent_bitmap_caching = v != 0;
    }
    if let Some(v) = get_int(ps, "autoreconnection enabled") {
        p.experience.auto_reconnect = v != 0;
    }
    if let Some(v) = get_int(ps, "compression") {
        p.experience.enable_compression = v != 0;
    }

    // Advanced & Gateway
    if let Some(al) = get_int(ps, "authentication level") {
        p.advanced.server_auth_level = ServerAuthLevel::from_rdp_value(al);
    }
    if let Some(nla) = get_int(ps, "enablecredsspsupport") {
        p.advanced.enable_nla = nla != 0;
    }
    if let Some(adm) = get_int(ps, "administrative session") {
        p.advanced.admin_session = adm != 0;
    }
    if let Some(ra) = get_int(ps, "restrictedadmin") {
        p.advanced.restricted_admin = ra != 0;
    }
    if let Some(shell) = get_str(ps, "alternate shell") {
        p.advanced.alternate_shell = shell.to_owned();
    }
    if let Some(dir) = get_str(ps, "shell working directory") {
        p.advanced.shell_working_dir = dir.to_owned();
    }
    if let Some(lbi) = get_str(ps, "loadbalanceinfo") {
        p.advanced.load_balance_info = lbi.to_owned();
    }
    if let Some(vm) = get_str(ps, "pcb") {
        p.advanced.vm_id = vm.to_owned();
    }

    if let Some(gw_mode) = get_int(ps, "gatewayusagemethod") {
        match gw_mode {
            1 => {
                p.advanced.gateway.mode = GatewayMode::UseTheseSettings;
                p.advanced.gateway.bypass_local = false;
            }
            2 => {
                p.advanced.gateway.mode = GatewayMode::UseTheseSettings;
                p.advanced.gateway.bypass_local = true;
            }
            3 => {
                p.advanced.gateway.mode = GatewayMode::AutoDetect;
            }
            4 => {
                p.advanced.gateway.mode = GatewayMode::DoNotUse;
                p.advanced.gateway.bypass_local = true;
            }
            _ => {
                p.advanced.gateway.mode = GatewayMode::DoNotUse;
                p.advanced.gateway.bypass_local = false;
            }
        }
    }
    if let Some(gw_host) = get_str(ps, "gatewayhostname") {
        p.advanced.gateway.hostname = gw_host.to_owned();
    }
    if let Some(gw_cred) = get_int(ps, "gatewaycredentialssource") {
        p.advanced.gateway.use_same_credentials = gw_cred == 0 || gw_cred == 5;
    }
    if let Some(gw_user) = get_str(ps, "gatewayusername") {
        p.advanced.gateway.username = gw_user.to_owned();
    }

    p
}

/// Converts a `ConnectionProfile` into a spec-compliant `.rdp` `PropertySet`.
/// Never emits plaintext passwords or secrets.
pub fn profile_to_property_set(p: &ConnectionProfile) -> PropertySet {
    let mut ps = PropertySet::new();

    // General
    let (host, port) = p.general.resolved_host_port();
    if !host.is_empty() {
        let addr = p.general.display_address();
        ps.insert("full address", addr);
    }
    ps.insert("server port", i64::from(port));
    if !p.general.username.trim().is_empty() {
        ps.insert("username", p.general.username.trim());
    }
    if !p.general.domain.trim().is_empty() {
        ps.insert("domain", p.general.domain.trim());
    }
    ps.insert(
        "prompt for credentials",
        i64::from(p.general.always_prompt_credentials),
    );

    // Display
    ps.insert(
        "screen mode id",
        if p.display.fullscreen { 2i64 } else { 1i64 },
    );
    let (w, h) = p.display.sanitized_dimensions();
    ps.insert("desktopwidth", i64::from(w));
    ps.insert("desktopheight", i64::from(h));
    ps.insert("use multimon", i64::from(p.display.use_all_monitors));
    ps.insert("session bpp", i64::from(p.display.color_depth.bits()));
    ps.insert("desktopscalefactor", i64::from(p.display.scale_factor));
    ps.insert(
        "smart sizing",
        i64::from(p.display.scaling_mode == ScalingMode::FitToWindow),
    );
    ps.insert(
        "dynamic resolution",
        i64::from(p.display.scaling_mode == ScalingMode::DynamicResize),
    );
    ps.insert(
        "displayconnectionbar",
        i64::from(p.display.display_connection_bar),
    );
    ps.insert("pinconnectionbar", i64::from(p.display.pin_connection_bar));

    // Local Resources
    ps.insert("audiomode", p.local_resources.audio_playback.rdp_value());
    ps.insert(
        "audioqualitymode",
        p.local_resources.audio_quality.rdp_value(),
    );
    ps.insert(
        "audiocapturemode",
        i64::from(p.local_resources.audio_recording),
    );
    ps.insert("keyboardhook", p.local_resources.keyboard_hook.rdp_value());
    ps.insert(
        "redirectclipboard",
        i64::from(p.local_resources.redirect_clipboard),
    );
    ps.insert(
        "redirectprinters",
        i64::from(p.local_resources.redirect_printers),
    );
    ps.insert(
        "redirectsmartcards",
        i64::from(p.local_resources.redirect_smartcards),
    );
    ps.insert(
        "redirectcomports",
        i64::from(p.local_resources.redirect_ports),
    );
    let drives_val = match p.local_resources.redirect_drives_mode {
        DriveRedirectMode::None => String::new(),
        DriveRedirectMode::AllLocalDrives => "*".to_owned(),
        DriveRedirectMode::DynamicDrives => "DynamicDrives".to_owned(),
        DriveRedirectMode::CustomFolders => p
            .local_resources
            .shared_folders
            .iter()
            .map(|f| f.path.to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join(";"),
    };
    ps.insert("drivestoredirect", drives_val);
    if p.local_resources.redirect_pnp_devices {
        ps.insert("devicestoredirect", "*");
    }

    // Experience
    ps.insert(
        "connection type",
        p.experience.connection_speed.rdp_connection_type(),
    );
    ps.insert(
        "disable wallpaper",
        i64::from(!p.experience.desktop_background),
    );
    ps.insert(
        "allow font smoothing",
        i64::from(p.experience.font_smoothing),
    );
    ps.insert(
        "allow desktop composition",
        i64::from(p.experience.desktop_composition),
    );
    ps.insert(
        "disable full window drag",
        i64::from(!p.experience.show_window_drag),
    );
    ps.insert(
        "disable menu anims",
        i64::from(!p.experience.menu_window_animation),
    );
    ps.insert("disable themes", i64::from(!p.experience.visual_styles));
    ps.insert(
        "bitmapcachepersistenable",
        i64::from(p.experience.persistent_bitmap_caching),
    );
    ps.insert(
        "autoreconnection enabled",
        i64::from(p.experience.auto_reconnect),
    );
    ps.insert("compression", i64::from(p.experience.enable_compression));

    // Advanced & Gateway
    ps.insert(
        "authentication level",
        p.advanced.server_auth_level.rdp_value(),
    );
    ps.insert("enablecredsspsupport", i64::from(p.advanced.enable_nla));
    ps.insert(
        "administrative session",
        i64::from(p.advanced.admin_session),
    );
    if p.advanced.restricted_admin {
        ps.insert("restrictedadmin", 1i64);
    }
    if !p.advanced.alternate_shell.trim().is_empty() {
        ps.insert("alternate shell", p.advanced.alternate_shell.trim());
    }
    if !p.advanced.shell_working_dir.trim().is_empty() {
        ps.insert(
            "shell working directory",
            p.advanced.shell_working_dir.trim(),
        );
    }
    if !p.advanced.load_balance_info.trim().is_empty() {
        ps.insert("loadbalanceinfo", p.advanced.load_balance_info.trim());
    }
    if !p.advanced.vm_id.trim().is_empty() {
        ps.insert("pcb", p.advanced.vm_id.trim());
    }

    let gw_usage = match p.advanced.gateway.mode {
        GatewayMode::DoNotUse => {
            if p.advanced.gateway.bypass_local {
                4i64
            } else {
                0i64
            }
        }
        GatewayMode::AutoDetect => 3i64,
        GatewayMode::UseTheseSettings => {
            if p.advanced.gateway.bypass_local {
                2i64
            } else {
                1i64
            }
        }
    };
    ps.insert("gatewayusagemethod", gw_usage);
    ps.insert(
        "gatewayprofileusagemethod",
        i64::from(p.advanced.gateway.mode == GatewayMode::UseTheseSettings),
    );
    if !p.advanced.gateway.hostname.trim().is_empty() {
        ps.insert("gatewayhostname", p.advanced.gateway.hostname.trim());
    }
    ps.insert(
        "gatewaycredentialssource",
        if p.advanced.gateway.use_same_credentials {
            0i64
        } else {
            1i64
        },
    );
    if !p.advanced.gateway.use_same_credentials && !p.advanced.gateway.username.trim().is_empty() {
        ps.insert("gatewayusername", p.advanced.gateway.username.trim());
    }

    // Defensive strip of any secret key
    let safe_keys: Vec<String> = ps
        .iter()
        .map(|(k, _)| k.to_string())
        .filter(|k| is_secret_key(k))
        .collect();
    for key in safe_keys {
        let _ = ps.remove(&key);
    }

    ps
}

/// Serializes a `ConnectionProfile` into standard `.rdp` text compatible with Windows `mstsc.exe`.
pub fn export_rdp_string(p: &ConnectionProfile) -> String {
    let ps = profile_to_property_set(p);
    ironrdp_rdpfile::write(&ps)
}

/// Writes a `.rdp` file to disk (UTF-8, readable by Windows `mstsc.exe`, macOS Windows App, and Rustop).
pub fn export_rdp_file(p: &ConnectionProfile, path: &Path) -> Result<()> {
    let content = export_rdp_string(p);
    fs::write(path, content)
        .with_context(|| format!("failed to write .rdp file {}", path.display()))
}

fn get_str<'a>(ps: &'a PropertySet, key: &str) -> Option<&'a str> {
    ps.get::<&str>(key)
}

fn get_int(ps: &PropertySet, key: &str) -> Option<i64> {
    ps.get::<i64>(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rdp_roundtrip_preserves_all_mstsc_fields_and_excludes_secrets() {
        let mut p = ConnectionProfile::default();
        p.general.computer = "workstation.corp.local:3390".into();
        p.general.username = "alice".into();
        p.general.domain = "CORP".into();
        p.display.fullscreen = true;
        p.display.width = 2560;
        p.display.height = 1440;
        p.display.use_all_monitors = true;
        p.display.color_depth = ColorDepth::TrueColor24;
        p.local_resources.audio_playback = AudioPlaybackSetting::PlayOnRemoteComputer;
        p.local_resources.audio_recording = true;
        p.local_resources.redirect_printers = true;
        p.local_resources.redirect_drives_mode = DriveRedirectMode::AllLocalDrives;
        p.experience.connection_speed = ConnectionSpeed::Wan;
        p.experience.desktop_background = false;
        p.experience.font_smoothing = true;
        p.advanced.server_auth_level = ServerAuthLevel::DoNotConnect;
        p.advanced.admin_session = true;
        p.advanced.alternate_shell = "notepad.exe".into();
        p.advanced.gateway.mode = GatewayMode::UseTheseSettings;
        p.advanced.gateway.hostname = "rdg.corp.local".into();
        p.advanced.gateway.bypass_local = false;

        let text = export_rdp_string(&p);
        assert!(!text.to_ascii_lowercase().contains("password"));

        let imported = parse_rdp_str(&text);
        assert_eq!(imported.general.computer, "workstation.corp.local:3390");
        assert_eq!(imported.general.username, "alice");
        assert_eq!(imported.general.domain, "CORP");
        assert!(imported.display.fullscreen);
        assert_eq!(imported.display.width, 2560);
        assert_eq!(imported.display.height, 1440);
        assert!(imported.display.use_all_monitors);
        assert_eq!(imported.display.color_depth, ColorDepth::TrueColor24);
        assert_eq!(
            imported.local_resources.audio_playback,
            AudioPlaybackSetting::PlayOnRemoteComputer
        );
        assert!(imported.local_resources.audio_recording);
        assert!(imported.local_resources.redirect_printers);
        assert_eq!(
            imported.local_resources.redirect_drives_mode,
            DriveRedirectMode::AllLocalDrives
        );
        assert_eq!(imported.experience.connection_speed, ConnectionSpeed::Wan);
        assert!(!imported.experience.desktop_background);
        assert!(imported.experience.font_smoothing);
        assert_eq!(
            imported.advanced.server_auth_level,
            ServerAuthLevel::DoNotConnect
        );
        assert!(imported.advanced.admin_session);
        assert_eq!(imported.advanced.alternate_shell, "notepad.exe");
        assert_eq!(
            imported.advanced.gateway.mode,
            GatewayMode::UseTheseSettings
        );
        assert_eq!(imported.advanced.gateway.hostname, "rdg.corp.local");
        assert!(!imported.advanced.gateway.bypass_local);
    }

    #[test]
    fn decodes_windows_mstsc_utf16le_bom_rdp_file() {
        let sample = "full address:s:10.0.0.42\r\ndesktopwidth:i:1600\r\ndesktopheight:i:900\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for u in sample.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let decoded = decode_rdp_bytes(&bytes).unwrap();
        let parsed = parse_rdp_str(&decoded);
        assert_eq!(parsed.general.computer, "10.0.0.42");
        assert_eq!(parsed.display.width, 1600);
        assert_eq!(parsed.display.height, 900);
    }
}
