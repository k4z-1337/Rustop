//! Native System Tray Icon & Background Keep-Alive.
//!
//! - On Windows: 100% native Win32 `Shell_NotifyIconW` tray icon using Rustop's embedded `.ico`
//!   with left-click restore and a native right-click context menu (Show Rustop, quick-connect
//!   saved profiles respecting Hide IP, Lock Rustop, and Quit). Zero extra crate dependencies!
//! - On Linux / macOS: clean no-op stub so cross-platform CI builds without GTK/AppIndicator deps.

use uuid::Uuid;

/// Entry displayed inside the system tray's quick-connect context menu.
#[derive(Debug, Clone)]
pub struct TrayProfileItem {
    pub id: Uuid,
    pub label: String,
}

/// Action emitted from the background tray window thread back into `RustopApp`.
#[derive(Debug, Clone)]
pub enum TrayAction {
    ShowWindow,
    QuickConnect(Uuid),
    LockApp,
    Quit,
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::{Mutex, OnceLock, mpsc};
    use std::thread::JoinHandle;

    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DispatchMessageW, EnumWindows, GetCursorPos, GetMessageW,
        GetWindowThreadProcessId, HICON, IsWindowVisible, LR_DEFAULTCOLOR,
        LookupIconIdFromDirectoryEx, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, PostMessageW,
        PostQuitMessage, RegisterClassW, SW_HIDE, SW_RESTORE, SW_SHOW, SetForegroundWindow,
        ShowWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
        TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_DESTROY, WM_LBUTTONDBLCLK,
        WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
    };
    use windows::core::{BOOL, PCWSTR};

    use super::{TrayAction, TrayProfileItem};

    const WM_TRAY_CALLBACK: u32 = WM_APP + 42;
    const TRAY_ICON_ID: u32 = 1;
    const CMD_SHOW: u32 = 1001;
    const CMD_LOCK: u32 = 1002;
    const CMD_QUIT: u32 = 1003;
    const CMD_PROFILE_BASE: u32 = 2000;

    static ICO_BYTES: &[u8] = include_bytes!("../assets/rustop.ico");

    struct TrayShared {
        tx: mpsc::Sender<TrayAction>,
        ctx: egui::Context,
        profiles: Vec<TrayProfileItem>,
        lock_enabled: bool,
    }

    static SHARED: OnceLock<Mutex<Option<TrayShared>>> = OnceLock::new();

    fn shared_slot() -> &'static Mutex<Option<TrayShared>> {
        SHARED.get_or_init(|| Mutex::new(None))
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn load_embedded_tray_icon() -> HICON {
        // SAFETY: Parsing static embedded `.ico` directory & creating a small 16x16 tray HICON.
        unsafe {
            let offset =
                LookupIconIdFromDirectoryEx(ICO_BYTES.as_ptr(), true, 16, 16, LR_DEFAULTCOLOR);
            if offset > 0 && (offset as usize) < ICO_BYTES.len() {
                let slice = &ICO_BYTES[offset as usize..];
                if let Ok(icon) =
                    CreateIconFromResourceEx(slice, true, 0x0003_0000, 16, 16, LR_DEFAULTCOLOR)
                {
                    return icon;
                }
            }
            HICON::default()
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_CALLBACK => {
                let event = (lparam.0 & 0xFFFF) as u32;
                if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                    emit_tray_action(TrayAction::ShowWindow);
                } else if event == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                LRESULT(0)
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    fn emit_tray_action(action: TrayAction) {
        if let Ok(guard) = shared_slot().lock()
            && let Some(st) = guard.as_ref()
        {
            let _ = st.tx.send(action);
            st.ctx.request_repaint();
        }
    }

    fn show_context_menu(hwnd: HWND) {
        let (profiles, lock_enabled) = {
            let Ok(guard) = shared_slot().lock() else {
                return;
            };
            let Some(st) = guard.as_ref() else {
                return;
            };
            (st.profiles.clone(), st.lock_enabled)
        };

        // SAFETY: Standard Win32 popup menu anchored at current cursor coordinates.
        unsafe {
            let Ok(menu) = CreatePopupMenu() else {
                return;
            };
            let show_w = to_wide("Show Rustop");
            let _ = AppendMenuW(menu, MF_STRING, CMD_SHOW as usize, PCWSTR(show_w.as_ptr()));

            if !profiles.is_empty() {
                let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                let hdr_w = to_wide("Quick Connect");
                let _ = AppendMenuW(menu, MF_GRAYED, 0, PCWSTR(hdr_w.as_ptr()));
                for (idx, item) in profiles.iter().take(8).enumerate() {
                    let lbl_w = to_wide(&format!("  {}", item.label));
                    let _ = AppendMenuW(
                        menu,
                        MF_STRING,
                        (CMD_PROFILE_BASE as usize) + idx,
                        PCWSTR(lbl_w.as_ptr()),
                    );
                }
            }

            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            if lock_enabled {
                let lock_w = to_wide("Lock Rustop");
                let _ = AppendMenuW(menu, MF_STRING, CMD_LOCK as usize, PCWSTR(lock_w.as_ptr()));
            }
            let quit_w = to_wide("Quit Rustop");
            let _ = AppendMenuW(menu, MF_STRING, CMD_QUIT as usize, PCWSTR(quit_w.as_ptr()));

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let chosen = TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
                pt.x,
                pt.y,
                Some(0),
                hwnd,
                None,
            );
            let _ = DestroyMenu(menu);

            let cmd = chosen.0 as u32;
            if cmd == CMD_SHOW {
                emit_tray_action(TrayAction::ShowWindow);
            } else if cmd == CMD_LOCK {
                emit_tray_action(TrayAction::LockApp);
            } else if cmd == CMD_QUIT {
                emit_tray_action(TrayAction::Quit);
            } else if cmd >= CMD_PROFILE_BASE {
                let idx = (cmd - CMD_PROFILE_BASE) as usize;
                if let Some(item) = profiles.get(idx) {
                    emit_tray_action(TrayAction::QuickConnect(item.id));
                }
            }
        }
    }

    /// Shows or hides this process's main GUI window (used when minimizing to / restoring from tray).
    pub fn set_main_windows_visible(visible: bool) {
        struct EnumCtx {
            pid: u32,
            visible: bool,
        }
        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = unsafe { &*(lparam.0 as *const EnumCtx) };
            let mut win_pid = 0u32;
            unsafe { GetWindowThreadProcessId(hwnd, Some(&mut win_pid)) };
            if win_pid == ctx.pid {
                let mut title_buf = [0u16; 128];
                let len = unsafe {
                    windows::Win32::UI::WindowsAndMessaging::GetWindowTextW(hwnd, &mut title_buf)
                };
                if len > 0 {
                    if ctx.visible {
                        let _ = unsafe { ShowWindow(hwnd, SW_SHOW) };
                        let _ = unsafe { ShowWindow(hwnd, SW_RESTORE) };
                        let _ = unsafe { SetForegroundWindow(hwnd) };
                    } else if unsafe { IsWindowVisible(hwnd) }.as_bool() {
                        let _ = unsafe { ShowWindow(hwnd, SW_HIDE) };
                    }
                }
            }
            BOOL(1)
        }
        let ctx = EnumCtx {
            pid: unsafe { GetCurrentProcessId() },
            visible,
        };
        let _ = unsafe { EnumWindows(Some(enum_proc), LPARAM(&ctx as *const EnumCtx as isize)) };
    }

    pub struct SystemTray {
        rx: mpsc::Receiver<TrayAction>,
        hwnd_raw: usize,
        worker: Option<JoinHandle<()>>,
    }

    impl SystemTray {
        pub fn new(ctx: egui::Context) -> Self {
            let (tx, rx) = mpsc::channel();
            if let Ok(mut guard) = shared_slot().lock() {
                *guard = Some(TrayShared {
                    tx,
                    ctx,
                    profiles: Vec::new(),
                    lock_enabled: false,
                });
            }

            let (hwnd_tx, hwnd_rx) = mpsc::sync_channel::<usize>(1);
            let worker = std::thread::Builder::new()
                .name("rustop-win-tray".to_owned())
                .spawn(move || unsafe {
                    let hinstance = GetModuleHandleW(None).unwrap_or_default();
                    let class_name = to_wide("RustopTrayHiddenWndClass");
                    let wc = WNDCLASSW {
                        lpfnWndProc: Some(tray_wnd_proc),
                        hInstance: hinstance.into(),
                        lpszClassName: PCWSTR(class_name.as_ptr()),
                        ..Default::default()
                    };
                    let _ = RegisterClassW(&wc);

                    let Ok(hwnd) = CreateWindowExW(
                        WINDOW_EX_STYLE(0),
                        PCWSTR(class_name.as_ptr()),
                        PCWSTR::null(),
                        WINDOW_STYLE(0),
                        0,
                        0,
                        0,
                        0,
                        None,
                        None,
                        Some(hinstance.into()),
                        None,
                    ) else {
                        let _ = hwnd_tx.send(0);
                        return;
                    };

                    let hicon = load_embedded_tray_icon();
                    let mut nid = NOTIFYICONDATAW {
                        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                        hWnd: hwnd,
                        uID: TRAY_ICON_ID,
                        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                        uCallbackMessage: WM_TRAY_CALLBACK,
                        hIcon: hicon,
                        ..Default::default()
                    };
                    let tip = to_wide("Rustop Remote Desktop");
                    let copy_len = tip.len().min(nid.szTip.len());
                    nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);

                    let added = Shell_NotifyIconW(NIM_ADD, &nid).as_bool();
                    let _ = hwnd_tx.send(hwnd.0 as usize);

                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }

                    if added {
                        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                    }
                    if !hicon.is_invalid() {
                        let _ = DestroyIcon(hicon);
                    }
                })
                .ok();

            let hwnd_raw = hwnd_rx.recv().unwrap_or(0);
            Self {
                rx,
                hwnd_raw,
                worker,
            }
        }

        pub fn update_menu(&self, profiles: Vec<TrayProfileItem>, lock_enabled: bool) {
            if let Ok(mut guard) = shared_slot().lock()
                && let Some(st) = guard.as_mut()
            {
                st.profiles = profiles;
                st.lock_enabled = lock_enabled;
            }
        }

        pub fn drain_actions(&self) -> Vec<TrayAction> {
            let mut out = Vec::new();
            while let Ok(a) = self.rx.try_recv() {
                out.push(a);
            }
            out
        }

        pub fn is_supported(&self) -> bool {
            self.hwnd_raw != 0
        }
    }

    impl Drop for SystemTray {
        fn drop(&mut self) {
            if self.hwnd_raw != 0 {
                let hwnd = HWND(self.hwnd_raw as *mut std::ffi::c_void);
                unsafe {
                    let _ = PostMessageW(Some(hwnd), WM_DESTROY, WPARAM(0), LPARAM(0));
                }
            }
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
            if let Ok(mut guard) = shared_slot().lock() {
                *guard = None;
            }
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::{TrayAction, TrayProfileItem};

    pub fn set_main_windows_visible(_visible: bool) {}

    pub struct SystemTray;

    impl SystemTray {
        pub fn new(_ctx: egui::Context) -> Self {
            Self
        }

        pub fn update_menu(&self, _profiles: Vec<TrayProfileItem>, _lock_enabled: bool) {}

        pub fn drain_actions(&self) -> Vec<TrayAction> {
            Vec::new()
        }

        pub fn is_supported(&self) -> bool {
            false
        }
    }
}

pub use platform::{SystemTray, set_main_windows_visible};
