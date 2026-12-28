use ironrdp::input::Scancode;

/// Controls which keyboard shortcuts the OS-level hook intercepts when Rustop's window is focused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HookCaptureMode {
    /// Launcher, modals, menus, or unfocused window: pass every key through to local OS & egui.
    Off = 0,
    /// Active RDP canvas in windowed mode (or `KeyboardHookMode::OnThisComputer`):
    /// Intercepts only clipboard shortcuts (`Ctrl+C/V/X`, `Ctrl+Ins`, `Shift+Ins/Del`) so
    /// `egui-winit` never swallows file/rich-object pastes or stalls RDP clipboard sync.
    ClipboardKeysOnly = 1,
    /// Active RDP canvas with remote system shortcuts enabled (Full Screen under
    /// `OnlyWhenFullscreen`, or always under `OnRemoteComputer`):
    /// Captures `Alt+Tab`, `Win` / `Win+<key>`, `Alt+Esc`, `Ctrl+Esc`, `Ctrl+Shift+Esc`,
    /// `Alt+F4`, `Alt+Space`, `PrintScreen`, AND clipboard shortcuts (`Ctrl+C/V/X`).
    FullRemoteShortcuts = 2,
}

/// Raw hardware scancode event captured directly from the OS low-level keyboard hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookKeyEvent {
    pub scancode: Scancode,
    pub pressed: bool,
    pub ctrl_down: bool,
    pub shift_down: bool,
    pub alt_down: bool,
}

#[cfg(windows)]
mod platform {
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
    use std::sync::{Mutex, OnceLock, mpsc};

    use ironrdp::input::Scancode;
    use tracing::warn;
    use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, VK_C, VK_CONTROL, VK_DELETE, VK_ESCAPE, VK_F4, VK_G, VK_INSERT, VK_K,
        VK_L, VK_LWIN, VK_MENU, VK_P, VK_R, VK_RETURN, VK_RWIN, VK_S, VK_SHIFT, VK_SNAPSHOT,
        VK_SPACE, VK_TAB, VK_V, VK_X,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, GetForegroundWindow, GetMessageW, GetWindowThreadProcessId,
        KBDLLHOOKSTRUCT, LLKHF_ALTDOWN, LLKHF_EXTENDED, LLKHF_INJECTED, MSG, PostThreadMessageW,
        SetWindowsHookExW, UnhookWindowsHookEx, WH_KEYBOARD_LL, WM_KEYDOWN, WM_KEYUP, WM_QUIT,
        WM_SYSKEYDOWN, WM_SYSKEYUP,
    };

    use super::{HookCaptureMode, HookKeyEvent};

    static HOOK_MODE: AtomicU8 = AtomicU8::new(0);
    static OUR_PID: AtomicU32 = AtomicU32::new(0);
    static HOOK_WIN_HELD: AtomicBool = AtomicBool::new(false);
    static INTERCEPTED_VK: [AtomicBool; 256] = [const { AtomicBool::new(false) }; 256];

    struct HookDispatch {
        tx: mpsc::Sender<HookKeyEvent>,
        ctx: egui::Context,
    }

    static DISPATCH: OnceLock<Mutex<Option<HookDispatch>>> = OnceLock::new();

    fn dispatch_slot() -> &'static Mutex<Option<HookDispatch>> {
        DISPATCH.get_or_init(|| Mutex::new(None))
    }

    fn reset_hook_tracking() {
        HOOK_WIN_HELD.store(false, Ordering::Relaxed);
        for slot in &INTERCEPTED_VK {
            slot.store(false, Ordering::Relaxed);
        }
    }

    #[inline]
    fn is_vk_down(vk: u16) -> bool {
        // SAFETY: `GetAsyncKeyState` is a thread-safe read-only query of hardware key state.
        (unsafe { GetAsyncKeyState(i32::from(vk)) } as u16 & 0x8000) != 0
    }

    #[inline]
    fn scancode_from_ll(vk: u16, kb: &KBDLLHOOKSTRUCT) -> Scancode {
        match vk {
            x if x == VK_LWIN.0 => Scancode::from_u8(true, 0x5B),
            x if x == VK_RWIN.0 => Scancode::from_u8(true, 0x5C),
            x if x == VK_SNAPSHOT.0 => Scancode::from_u8(true, 0x37),
            x if x == VK_INSERT.0 => Scancode::from_u8(true, 0x52),
            x if x == VK_DELETE.0 => Scancode::from_u8(true, 0x53),
            _ => {
                let code = (kb.scanCode & 0xFF) as u8;
                let extended = (kb.flags.0 & LLKHF_EXTENDED.0) != 0;
                Scancode::from_u8(extended, code)
            }
        }
    }

    unsafe extern "system" fn low_level_keyboard_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code < 0 {
            return unsafe { CallNextHookEx(None, code, wparam, lparam) };
        }

        let mode = HOOK_MODE.load(Ordering::Relaxed);
        if mode == HookCaptureMode::Off as u8 {
            return unsafe { CallNextHookEx(None, code, wparam, lparam) };
        }

        let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        // Never intercept synthetic/injected events (avoids feedback loops)
        if (kb.flags.0 & LLKHF_INJECTED.0) != 0 {
            return unsafe { CallNextHookEx(None, code, wparam, lparam) };
        }

        // Verify Rustop's own process owns the foreground window before touching any key
        let fg = unsafe { GetForegroundWindow() };
        if fg.0.is_null() {
            return unsafe { CallNextHookEx(None, code, wparam, lparam) };
        }
        let mut fg_pid = 0u32;
        unsafe { GetWindowThreadProcessId(fg, Some(&mut fg_pid)) };
        if fg_pid != OUR_PID.load(Ordering::Relaxed) {
            return unsafe { CallNextHookEx(None, code, wparam, lparam) };
        }

        let msg = wparam.0 as u32;
        let pressed = matches!(msg, WM_KEYDOWN | WM_SYSKEYDOWN);
        let released = matches!(msg, WM_KEYUP | WM_SYSKEYUP);
        if !pressed && !released {
            return unsafe { CallNextHookEx(None, code, wparam, lparam) };
        }

        let vk = (kb.vkCode & 0xFFFF) as u16;
        let vk_idx = usize::from(vk.min(255));
        let ctrl = is_vk_down(VK_CONTROL.0);
        let shift = is_vk_down(VK_SHIFT.0);
        let alt = is_vk_down(VK_MENU.0) || (kb.flags.0 & LLKHF_ALTDOWN.0) != 0;
        let win_held = HOOK_WIN_HELD.load(Ordering::Relaxed);

        // Always keep Rustop local hotkeys local:
        // Ctrl+Alt+Enter (fullscreen), Ctrl+Alt+P (capture shield), Ctrl+Alt+S (copy screenshot),
        // Ctrl+Alt+K (quick-switch palette), Ctrl+Alt+V (paste as keystrokes), Ctrl+Alt+L (lock),
        // Ctrl+Alt+G (multi-session wall view), Ctrl+Alt+R (session clip recorder),
        // and Ctrl+Alt+Del (OS CAD).
        if ctrl
            && alt
            && (vk == VK_RETURN.0
                || vk == VK_P.0
                || vk == VK_S.0
                || vk == VK_K.0
                || vk == VK_V.0
                || vk == VK_L.0
                || vk == VK_G.0
                || vk == VK_R.0
                || vk == VK_DELETE.0)
        {
            return unsafe { CallNextHookEx(None, code, wparam, lparam) };
        }

        // Track Win key release cleanly even if mode transitions mid-chord
        if released && (vk == VK_LWIN.0 || vk == VK_RWIN.0) {
            HOOK_WIN_HELD.store(false, Ordering::Relaxed);
        }

        let should_intercept = if released {
            INTERCEPTED_VK[vk_idx].swap(false, Ordering::Relaxed)
        } else {
            // Clipboard shortcuts AND plain/Ctrl/Shift Tab are intercepted in both
            // ClipboardKeysOnly (windowed) and FullRemoteShortcuts (fullscreen / OnRemoteComputer)
            // so `egui` NEVER steals Tab to cycle host toolbar focus and `egui-winit` never
            // swallows file/rich clipboard Ctrl+V or intercepts Ctrl+C/X.
            let is_tab_for_remote = !alt && !win_held && vk == VK_TAB.0;
            let is_clipboard_combo =
                (ctrl && !alt && !win_held && (vk == VK_C.0 || vk == VK_V.0 || vk == VK_X.0))
                    || (ctrl && !alt && !shift && !win_held && vk == VK_INSERT.0)
                    || (shift
                        && !ctrl
                        && !alt
                        && !win_held
                        && (vk == VK_INSERT.0 || vk == VK_DELETE.0));

            // Full OS shell shortcuts intercepted when remote keyboard hook mode is active (2)
            let is_remote_os_combo = mode == HookCaptureMode::FullRemoteShortcuts as u8
                && (vk == VK_LWIN.0
                    || vk == VK_RWIN.0
                    || win_held
                    || (alt && !ctrl && vk == VK_TAB.0)
                    || (alt && !ctrl && vk == VK_ESCAPE.0)
                    || (ctrl && !alt && vk == VK_ESCAPE.0)
                    || (alt && !ctrl && vk == VK_F4.0)
                    || (alt && !ctrl && vk == VK_SPACE.0)
                    || vk == VK_SNAPSHOT.0);

            if is_tab_for_remote || is_clipboard_combo || is_remote_os_combo {
                if vk == VK_LWIN.0 || vk == VK_RWIN.0 {
                    HOOK_WIN_HELD.store(true, Ordering::Relaxed);
                }
                INTERCEPTED_VK[vk_idx].store(true, Ordering::Relaxed);
                true
            } else {
                false
            }
        };

        if should_intercept {
            let ev = HookKeyEvent {
                scancode: scancode_from_ll(vk, kb),
                pressed,
                ctrl_down: ctrl,
                shift_down: shift,
                alt_down: alt,
            };
            if let Ok(guard) = dispatch_slot().try_lock()
                && let Some(d) = guard.as_ref()
            {
                let _ = d.tx.send(ev);
                d.ctx.request_repaint();
            }
            return LRESULT(1);
        }

        unsafe { CallNextHookEx(None, code, wparam, lparam) }
    }

    pub struct SystemKeyboardHook {
        rx: mpsc::Receiver<HookKeyEvent>,
        thread_id: Option<u32>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl SystemKeyboardHook {
        pub fn new(ctx: egui::Context) -> Self {
            OUR_PID.store(std::process::id(), Ordering::Relaxed);
            HOOK_MODE.store(HookCaptureMode::Off as u8, Ordering::Relaxed);
            reset_hook_tracking();

            let (tx, rx) = mpsc::channel();
            if let Ok(mut guard) = dispatch_slot().lock() {
                *guard = Some(HookDispatch { tx, ctx });
            }

            let (tid_tx, tid_rx) = mpsc::sync_channel::<u32>(1);
            let join = std::thread::Builder::new()
                .name("rustop-win-kbd-hook".to_owned())
                .spawn(move || {
                    let tid = unsafe { GetCurrentThreadId() };
                    let hook = match unsafe {
                        SetWindowsHookExW(WH_KEYBOARD_LL, Some(low_level_keyboard_proc), None, 0)
                    } {
                        Ok(h) => h,
                        Err(err) => {
                            warn!(%err, "Failed to install Windows WH_KEYBOARD_LL hook");
                            let _ = tid_tx.send(0);
                            return;
                        }
                    };
                    let _ = tid_tx.send(tid);

                    let mut msg = MSG::default();
                    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 > 0 {}

                    let _ = unsafe { UnhookWindowsHookEx(hook) };
                })
                .ok();

            let thread_id = tid_rx.recv().ok().filter(|&id| id != 0);

            Self {
                rx,
                thread_id,
                join,
            }
        }

        pub fn set_mode(&self, mode: HookCaptureMode) {
            let prev = HOOK_MODE.swap(mode as u8, Ordering::Relaxed);
            if mode == HookCaptureMode::Off && prev != HookCaptureMode::Off as u8 {
                reset_hook_tracking();
            }
        }

        pub fn drain_events(&self) -> Vec<HookKeyEvent> {
            let mut out = Vec::new();
            while let Ok(ev) = self.rx.try_recv() {
                out.push(ev);
            }
            out
        }
    }

    impl Drop for SystemKeyboardHook {
        fn drop(&mut self) {
            HOOK_MODE.store(HookCaptureMode::Off as u8, Ordering::Relaxed);
            reset_hook_tracking();
            if let Ok(mut guard) = dispatch_slot().lock() {
                *guard = None;
            }
            if let Some(tid) = self.thread_id.take() {
                let _ = unsafe { PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0)) };
            }
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::{HookCaptureMode, HookKeyEvent};

    pub struct SystemKeyboardHook;

    impl SystemKeyboardHook {
        pub fn new(_ctx: egui::Context) -> Self {
            Self
        }

        pub fn set_mode(&self, _mode: HookCaptureMode) {}

        pub fn drain_events(&self) -> Vec<HookKeyEvent> {
            Vec::new()
        }
    }
}

pub use platform::SystemKeyboardHook;
