/// Result of applying OS-native window capture / screenshare protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureProtectionStatus {
    /// Whether this operating system supports client-side window capture blocking.
    pub os_supported: bool,
    /// Number of visible top-level application windows updated.
    pub applied_windows: usize,
}

/// Applies or removes OS-native screen-capture / screenshare protection on all visible
/// top-level windows owned by the current UI thread.
///
/// - **Windows 10 (2004+) / Windows 11:** `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`
///   hides/blacks out the entire window (including IP, credentials, and remote desktop) from
///   Discord, OBS, Zoom, Teams, Snipping Tool, `BitBlt`, DXGI, and Windows Graphics Capture,
///   while keeping the window 100% visible on your physical monitor.
/// - **Older Windows 10 / 8:** Automatically falls back to `WDA_MONITOR` (solid black box
///   in screen captures).
/// - **Linux / macOS:** Returns `os_supported = false` (UI IP/title redaction still applies).
#[cfg(windows)]
pub fn apply_capture_protection(enabled: bool) -> CaptureProtectionStatus {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumThreadWindows, IsWindowVisible, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
        WDA_MONITOR, WDA_NONE,
    };
    use windows::core::BOOL;

    struct Ctx {
        enabled: bool,
        applied: AtomicUsize,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
            return BOOL(1);
        }
        let ctx = unsafe { &*(lparam.0 as *const Ctx) };
        let ok = if ctx.enabled {
            // Prefer WDA_EXCLUDEFROMCAPTURE (hides both contents and title bar from OBS/Discord/WGC),
            // falling back to WDA_MONITOR (blacks out window contents) on older Windows 10 builds.
            unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) }
                .or_else(|_| unsafe { SetWindowDisplayAffinity(hwnd, WDA_MONITOR) })
                .is_ok()
        } else {
            unsafe { SetWindowDisplayAffinity(hwnd, WDA_NONE) }.is_ok()
        };
        if ok {
            ctx.applied.fetch_add(1, Ordering::Relaxed);
        }
        BOOL(1)
    }

    let ctx = Ctx {
        enabled,
        applied: AtomicUsize::new(0),
    };
    let tid = unsafe { GetCurrentThreadId() };
    let _ =
        unsafe { EnumThreadWindows(tid, Some(enum_proc), LPARAM((&ctx as *const Ctx) as isize)) };

    CaptureProtectionStatus {
        os_supported: true,
        applied_windows: ctx.applied.load(Ordering::Relaxed),
    }
}

#[cfg(not(windows))]
pub fn apply_capture_protection(_enabled: bool) -> CaptureProtectionStatus {
    CaptureProtectionStatus {
        os_supported: false,
        applied_windows: 0,
    }
}

/// Masks a remote IP address or hostname for Streamer / Privacy mode.
pub fn mask_host(raw: &str) -> String {
    if raw.trim().is_empty() {
        String::new()
    } else {
        "•••.•••.•••.•••".to_owned()
    }
}

/// Masks a username for Streamer / Privacy mode.
pub fn mask_username(raw: &str) -> String {
    if raw.trim().is_empty() {
        String::new()
    } else {
        "••••••".to_owned()
    }
}

/// Computes a privacy-safe OS window title so Discord/OBS window pickers and taskbar previews
/// never reveal server IPs when capture protection or IP masking is enabled.
pub fn safe_window_title(
    session_title: Option<&str>,
    protect_from_capture: bool,
    mask_addresses: bool,
) -> String {
    let redact = protect_from_capture || mask_addresses;
    match (session_title, redact) {
        (Some(_), true) => "Protected Session — Rustop".to_owned(),
        (None, true) => "Rustop (Protected)".to_owned(),
        (Some(title), false) => format!("{title} — Rustop"),
        (None, false) => "Rustop".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_hosts_usernames_and_window_titles_cleanly() {
        assert_eq!(mask_host(""), "");
        assert_eq!(mask_host("158.69.127.191"), "•••.•••.•••.•••");
        assert_eq!(mask_username(""), "");
        assert_eq!(mask_username("Administrator"), "••••••");

        assert_eq!(safe_window_title(None, false, false), "Rustop");
        assert_eq!(safe_window_title(None, true, false), "Rustop (Protected)");
        assert_eq!(
            safe_window_title(Some("158.69.127.191"), false, false),
            "158.69.127.191 — Rustop"
        );
        assert_eq!(
            safe_window_title(Some("158.69.127.191"), true, false),
            "Protected Session — Rustop"
        );
        assert_eq!(
            safe_window_title(Some("158.69.127.191"), false, true),
            "Protected Session — Rustop"
        );
    }
}
