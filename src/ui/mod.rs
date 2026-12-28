pub mod launcher;
pub mod viewer;
pub mod wall;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use egui::{Align, Color32, Frame, Layout, Margin, Pos2, RichText, Stroke, Vec2, ViewportCommand};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::certs::TrustedCertStore;
use crate::cli::CliArgs;
use crate::credentials::CredentialStore;
use crate::jumplist::{clear_jump_list, sync_jump_list};
use crate::keymap::{
    combo_alt_f4, combo_alt_tab, combo_ctrl_alt_del, combo_print_screen, combo_task_manager,
    combo_win_key,
};
use crate::lock::{prompt_windows_hello, windows_hello_available};
use crate::privacy::{apply_capture_protection, mask_host, safe_window_title};
use crate::profile::{
    ConnectionProfile, ProfileStore, SavedWireGuardTunnel, ScalingMode, ThemePreference,
};
use crate::rdp_file::{export_rdp_file, import_rdp_file};
use crate::recorder::persist_recording;
use crate::session::{
    ActiveSession, CertTrustDecision, CertTrustPrompt, MicChannelStatus, REMOTE_MIC_FIX_POWERSHELL,
    REMOTE_OPEN_SOUND_SETTINGS_MACRO, SessionCredentials, SessionState, classify_auth_failure,
    list_local_audio_devices, remote_mic_fix_macro,
};
use crate::snippets::CommandSnippet;
use crate::ssh_tunnel::{SshJumpSecrets, probe_ssh_tunnel};
use crate::tray::{SystemTray, TrayAction, TrayProfileItem, set_main_windows_visible};
use crate::ui::launcher::{COMPACT_SIZE, EXPANDED_SIZE, LauncherAction, LauncherState};
use crate::ui::viewer::{ViewerAction, show_session_viewer};
use crate::ui::wall::{WallAction, show_wall_view};
use crate::vault::{export_vault_file, import_vault_file};
use crate::watchdog::{
    OnlineStatus, ProbeUpdate, RebootReadyEvent, RebootWatchdog, spawn_profile_status_probes,
};
use crate::win_hook::{HookCaptureMode, SystemKeyboardHook};
use crate::wireguard::{WireGuardSecrets, parse_wireguard_conf, probe_wireguard_tunnel};
use crate::wol::{probe_tcp_latency, send_wake_on_lan};

const CRED_PROMPT_SIZE: [f32; 2] = [476.0, 325.0];
const CERT_PROMPT_SIZE: [f32; 2] = [476.0, 395.0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Launcher,
    Wall,
    Session(Uuid),
}

struct PendingCredentialPrompt {
    profile: ConnectionProfile,
    username: String,
    domain: String,
    password: String,
    gateway_password: String,
    wireguard_secrets: WireGuardSecrets,
    ssh_secrets: SshJumpSecrets,
    show_password: bool,
    save_to_keyring: bool,
    needs_gateway_password: bool,
    error_message: Option<String>,
    initial_focus_done: bool,
}

/// Top-level Rustop GUI application hosting the 1:1 classic mstsc-style Launcher,
/// compact in-window Credential / Connecting / Certificate flow, and GPU-accelerated RDP sessions.
pub struct RustopApp {
    rt: tokio::runtime::Runtime,
    store: ProfileStore,
    trusted_certs: Arc<Mutex<TrustedCertStore>>,
    launcher: LauncherState,
    /// Established sessions displayed in the full remote desktop viewer.
    sessions: Vec<ActiveSession>,
    /// In-flight connection still performing TLS/CredSSP handshake inside the compact mstsc window
    /// (window does NOT resize to a giant black canvas until `SessionState::Connected` arrives!).
    connecting_session: Option<ActiveSession>,
    active_view: ActiveView,
    is_fullscreen: bool,
    show_diagnostics: bool,
    show_trusted_certs_modal: bool,
    show_help_modal: bool,
    show_lock_settings_modal: bool,
    show_snippets_modal: bool,
    show_vault_modal: bool,
    show_mic_modal: bool,
    show_clear_data_confirm: bool,
    public_mode: bool,

    // Per-session one-shot notification trackers for automatic post-connect microphone checks
    mic_check_notified: HashSet<Uuid>,
    mic_active_notified: HashSet<Uuid>,

    // Command Snippets editor state
    snippet_edit_name: String,
    snippet_edit_body: String,
    snippet_edit_desc: String,

    // Encrypted .rustopvault Backup / Transfer modal state
    vault_passphrase: String,
    vault_confirm_pass: String,
    vault_include_secrets: bool,
    vault_status: Option<(bool, String)>,

    // Live Online / Latency Probes & "Wait for Reboot" Watchdog
    probe_tx: std::sync::mpsc::Sender<ProbeUpdate>,
    probe_rx: std::sync::mpsc::Receiver<ProbeUpdate>,
    reboot_tx: std::sync::mpsc::Sender<RebootReadyEvent>,
    reboot_rx: std::sync::mpsc::Receiver<RebootReadyEvent>,
    reboot_watch: Option<RebootWatchdog>,

    // Native System Tray (Windows Shell_NotifyIconW keep-alive & quick-connect)
    tray: SystemTray,
    hidden_to_tray: bool,

    // Quick-Switch Command Palette (Ctrl+Alt+K)
    show_quick_switch: bool,
    quick_switch_query: String,
    quick_switch_selected: usize,
    quick_switch_focus_needed: bool,

    // Application Lock (Windows Hello / Salted Master PIN + Idle Auto-Lock)
    app_locked: bool,
    lock_pin_input: String,
    lock_error: Option<String>,
    lock_failed_attempts: u32,
    lock_cooldown_until: Option<Instant>,
    lock_focus_needed: bool,
    hello_available: bool,
    hello_pending: bool,
    hello_auto_triggered: bool,
    hello_tx: std::sync::mpsc::Sender<Result<bool, String>>,
    hello_rx: std::sync::mpsc::Receiver<Result<bool, String>>,
    hello_avail_rx: std::sync::mpsc::Receiver<bool>,
    lock_new_pin: String,
    lock_confirm_pin: String,
    lock_setup_status: Option<(bool, String)>,
    last_activity: Instant,

    // Non-blocking transient toast feedback for screenshots, keystroke paste, and file drops
    toast_message: Option<(bool, String, Instant)>,

    // OS-level screen capture protection tracking (applied on startup, toggle, and fullscreen transitions)
    last_applied_capture_protection: Option<bool>,
    capture_reapply_frames: u8,
    last_window_title: String,

    // Interactive security & credential steps
    cert_prompt_tx: std::sync::mpsc::Sender<CertTrustPrompt>,
    cert_prompt_rx: std::sync::mpsc::Receiver<CertTrustPrompt>,
    active_cert_prompt: Option<CertTrustPrompt>,
    pending_cred_prompt: Option<PendingCredentialPrompt>,

    // Tracks last requested compact size so we only emit ViewportCommand::InnerSize on state transitions
    last_compact_size: Option<[f32; 2]>,
    // Remembers windowed session size so exiting Full Screen restores cleanly instead of reverting to compact launcher size
    last_windowed_session_size: Vec2,

    // Async TCP ping, WireGuard, & SSH bastion probe result channels
    ping_tx: std::sync::mpsc::Sender<(bool, String)>,
    ping_rx: std::sync::mpsc::Receiver<(bool, String)>,
    wg_test_tx: std::sync::mpsc::Sender<(bool, String)>,
    wg_test_rx: std::sync::mpsc::Receiver<(bool, String)>,
    ssh_test_tx: std::sync::mpsc::Sender<(bool, String)>,
    ssh_test_rx: std::sync::mpsc::Receiver<(bool, String)>,

    // One-shot startup auto-connect (for `rustop /v:...` or `rustop file.rdp`)
    startup_auto_connect: bool,

    // OS-level low-level keyboard hook (Windows WH_KEYBOARD_LL) for 1:1 mstsc Alt+Tab, Win, & Ctrl+C/V forwarding
    kbd_hook: SystemKeyboardHook,
}

impl RustopApp {
    pub fn new(cc: &eframe::CreationContext<'_>, cli: CliArgs) -> anyhow::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        let store = ProfileStore::load_default();
        let trusted_certs = Arc::new(Mutex::new(TrustedCertStore::load_default()));

        apply_theme(&cc.egui_ctx, store.theme);

        let mut launcher = LauncherState::default();
        let mut startup_auto_connect = cli.should_auto_connect();

        if let Some(prof_query) = &cli.profile {
            if let Some(found) = store.find_by_name_or_host(prof_query) {
                launcher.draft = found.clone();
            } else {
                launcher.status_banner =
                    Some((false, format!("Saved profile '{prof_query}' not found.")));
                startup_auto_connect = false;
            }
        } else if let Some(rdp_path) = &cli.rdp_file {
            match import_rdp_file(rdp_path) {
                Ok(prof) => {
                    launcher.draft = prof;
                }
                Err(err) => {
                    launcher.status_banner =
                        Some((false, format!("Could not open .rdp file: {err}")));
                    startup_auto_connect = false;
                }
            }
        } else if let Some(host_arg) = &cli.host {
            // If CLI `/v:host[:port]` matches a saved profile, inherit its saved username & keyring ID
            let mut probe = ConnectionProfile::default();
            probe.general.computer = host_arg.clone();
            if let Some(p) = cli.port {
                probe.general.port = p;
            }
            let (h, p) = probe.general.resolved_host_port();
            if let Some(found) = store.find_by_host_port(&h, p) {
                launcher.draft = found.clone();
            }
        } else if let Some(last) = store.last_connected_profile() {
            // Classic mstsc.exe startup behavior: autofill with your last connected machine!
            launcher.draft = last.clone();
        } else if let Some(recent_host) = store.recent_computers.first() {
            launcher.draft.general.computer = recent_host.clone();
        }

        cli.apply_to_profile(&mut launcher.draft);

        if !cli.public_mode {
            load_keyring_passwords_into_launcher(&mut launcher);
        }
        if let Some(cli_wg_secrets) = cli.wireguard_secrets() {
            launcher.wg_secrets = cli_wg_secrets;
            launcher.wg_key_loaded_from_keyring = false;
        }
        if !cli.public_mode {
            sync_jump_list(&store);
        }

        let (cert_prompt_tx, cert_prompt_rx) = std::sync::mpsc::channel();
        let (ping_tx, ping_rx) = std::sync::mpsc::channel();
        let (wg_test_tx, wg_test_rx) = std::sync::mpsc::channel();
        let (hello_tx, hello_rx) = std::sync::mpsc::channel();
        let (hello_avail_tx, hello_avail_rx) = std::sync::mpsc::channel();
        let (ssh_test_tx, ssh_test_rx) = std::sync::mpsc::channel();
        let (probe_tx, probe_rx) = std::sync::mpsc::channel();
        let (reboot_tx, reboot_rx) = std::sync::mpsc::channel();
        {
            let ctx_probe = cc.egui_ctx.clone();
            std::thread::spawn(move || {
                let avail = windows_hello_available();
                let _ = hello_avail_tx.send(avail);
                ctx_probe.request_repaint();
            });
        }
        let kbd_hook = SystemKeyboardHook::new(cc.egui_ctx.clone());
        let tray = SystemTray::new(cc.egui_ctx.clone());
        let initial_protect = store.protect_from_capture;
        let start_locked = store.lock.is_actively_configured();

        let mut app = Self {
            rt,
            store,
            trusted_certs,
            launcher,
            sessions: Vec::new(),
            connecting_session: None,
            active_view: ActiveView::Launcher,
            is_fullscreen: false,
            show_diagnostics: false,
            show_trusted_certs_modal: false,
            show_help_modal: false,
            show_lock_settings_modal: false,
            show_snippets_modal: false,
            show_vault_modal: false,
            show_mic_modal: false,
            show_clear_data_confirm: false,
            public_mode: cli.public_mode,
            mic_check_notified: HashSet::new(),
            mic_active_notified: HashSet::new(),
            snippet_edit_name: String::new(),
            snippet_edit_body: String::new(),
            snippet_edit_desc: String::new(),
            vault_passphrase: String::new(),
            vault_confirm_pass: String::new(),
            vault_include_secrets: true,
            vault_status: None,
            probe_tx,
            probe_rx,
            reboot_tx,
            reboot_rx,
            reboot_watch: None,
            tray,
            hidden_to_tray: false,
            show_quick_switch: false,
            quick_switch_query: String::new(),
            quick_switch_selected: 0,
            quick_switch_focus_needed: false,
            app_locked: start_locked,
            lock_pin_input: String::new(),
            lock_error: None,
            lock_failed_attempts: 0,
            lock_cooldown_until: None,
            lock_focus_needed: start_locked,
            hello_available: false,
            hello_pending: false,
            hello_auto_triggered: false,
            hello_tx,
            hello_rx,
            hello_avail_rx,
            lock_new_pin: String::new(),
            lock_confirm_pin: String::new(),
            lock_setup_status: None,
            last_activity: Instant::now(),
            toast_message: None,
            last_applied_capture_protection: None,
            capture_reapply_frames: if initial_protect { 4 } else { 0 },
            last_window_title: String::new(),
            cert_prompt_tx,
            cert_prompt_rx,
            active_cert_prompt: None,
            pending_cred_prompt: None,
            last_compact_size: Some(COMPACT_SIZE),
            last_windowed_session_size: Vec2::new(1280.0, 760.0),
            ping_tx,
            ping_rx,
            wg_test_tx,
            wg_test_rx,
            ssh_test_tx,
            ssh_test_rx,
            startup_auto_connect,
            kbd_hook,
        };
        app.sync_tray_menu();
        if !app.public_mode && !app.store.profiles.is_empty() {
            app.refresh_online_statuses(&cc.egui_ctx);
        }
        Ok(app)
    }

    fn sync_tray_menu(&self) {
        let mask = self.store.mask_addresses;
        let mut sorted = self.store.profiles.clone();
        sorted.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| b.last_connected.cmp(&a.last_connected))
        });
        let items: Vec<TrayProfileItem> = sorted
            .into_iter()
            .take(8)
            .map(|p| {
                let raw = p.display_title();
                let label = if mask { mask_host(&raw) } else { raw };
                TrayProfileItem { id: p.id, label }
            })
            .collect();
        self.tray
            .update_menu(items, self.store.lock.is_actively_configured());
    }

    fn hide_to_tray(&mut self, ctx: &egui::Context) {
        if !self.tray.is_supported() {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
            return;
        }
        for s in &mut self.sessions {
            s.release_all_input();
        }
        self.kbd_hook.set_mode(HookCaptureMode::Off);
        self.hidden_to_tray = true;
        set_main_windows_visible(false);
    }

    fn restore_from_tray(&mut self, ctx: &egui::Context) {
        self.hidden_to_tray = false;
        set_main_windows_visible(true);
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        if self.store.protect_from_capture {
            self.capture_reapply_frames = 3;
        }
    }

    fn refresh_online_statuses(&mut self, ctx: &egui::Context) {
        let profiles = self.store.profiles.clone();
        for p in &profiles {
            if !p.advanced.wireguard.is_active() && !p.advanced.ssh_jump.is_active() {
                self.launcher
                    .online_statuses
                    .insert(p.id, OnlineStatus::Checking);
            }
        }
        let ctx_c = ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx_c.request_repaint());
        spawn_profile_status_probes(self.rt.handle(), profiles, self.probe_tx.clone(), repaint);
    }

    fn start_reboot_watch(
        &mut self,
        ctx: &egui::Context,
        session_id: Option<Uuid>,
        profile: ConnectionProfile,
    ) {
        if let Some(old) = self.reboot_watch.take() {
            old.cancel();
        }
        let creds = self.credentials_for_profile(&profile);
        let label = if self.store.mask_addresses {
            "Protected Host".to_owned()
        } else {
            profile.display_title()
        };
        let ctx_c = ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx_c.request_repaint());
        let watch = RebootWatchdog::start(
            self.rt.handle(),
            session_id,
            profile,
            label.clone(),
            creds.wireguard_secrets,
            creds.ssh_secrets,
            self.reboot_tx.clone(),
            repaint,
        );
        self.reboot_watch = Some(watch);
        self.show_toast(
            ctx,
            true,
            format!("Watching '{label}' — will auto-reconnect as soon as it's back online."),
        );
    }

    fn toggle_recording_for_session(&mut self, ctx: &egui::Context, sid: Uuid) {
        let is_rec = self
            .sessions
            .iter()
            .find(|s| s.id == sid)
            .is_some_and(ActiveSession::is_recording);

        if is_rec {
            let stop_res = self
                .sessions
                .iter_mut()
                .find(|s| s.id == sid)
                .map(|s| (s.title.clone(), s.stop_recording()));
            if let Some((title, res)) = stop_res {
                match res {
                    Ok(finished) => {
                        let safe_title =
                            title.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");
                        let default_name = format!(
                            "rustop_clip_{}_{}.gif",
                            safe_title,
                            chrono::Local::now().format("%Y%m%d_%H%M%S")
                        );
                        if let Some(dst) = rfd::FileDialog::new()
                            .add_filter("Animated GIF Clip", &["gif"])
                            .set_file_name(&default_name)
                            .save_file()
                        {
                            match persist_recording(&finished.temp_path, &dst) {
                                Ok(()) => {
                                    let fname = dst
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("clip.gif");
                                    self.show_toast(
                                        ctx,
                                        true,
                                        format!(
                                            "Saved clip ({}s, {} frames) → {fname}",
                                            finished.duration.as_secs().max(1),
                                            finished.frame_count
                                        ),
                                    );
                                }
                                Err(err) => {
                                    let _ = std::fs::remove_file(&finished.temp_path);
                                    self.show_toast(
                                        ctx,
                                        false,
                                        format!("Could not save clip: {err}"),
                                    );
                                }
                            }
                        } else {
                            let _ = std::fs::remove_file(&finished.temp_path);
                            self.show_toast(ctx, true, "Recording discarded.");
                        }
                    }
                    Err(err) => {
                        self.show_toast(ctx, false, format!("Recording error: {err}"));
                    }
                }
            }
        } else if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
            match session.start_recording() {
                Ok(()) => {
                    self.show_toast(
                        ctx,
                        true,
                        "Recording remote desktop clip... (Ctrl+Alt+R to stop & save)",
                    );
                }
                Err(err) => {
                    self.show_toast(ctx, false, format!("Could not start recording: {err}"));
                }
            }
        }
    }

    fn toggle_wall_view(&mut self, ctx: &egui::Context) {
        if self.sessions.is_empty() {
            self.show_toast(
                ctx,
                false,
                "Open at least one RDP session to use Wall View.",
            );
            return;
        }
        match self.active_view {
            ActiveView::Wall => {
                if let Some(first) = self.sessions.first() {
                    self.active_view = ActiveView::Session(first.id);
                }
            }
            ActiveView::Session(_) | ActiveView::Launcher => {
                if self.is_fullscreen {
                    self.exit_fullscreen_to_windowed(ctx, None);
                }
                self.active_view = ActiveView::Wall;
            }
        }
        self.sync_window_title(ctx);
    }

    fn run_snippet_for_session(&mut self, ctx: &egui::Context, sid: Uuid, body: &str) {
        let rt_handle = self.rt.handle().clone();
        if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
            let steps = session.run_snippet_macro(&rt_handle, body);
            if steps > 0 {
                self.show_toast(
                    ctx,
                    true,
                    format!("Running snippet ({steps} steps — Esc to stop)"),
                );
            }
        }
    }

    fn toggle_microphone_for_session(&mut self, ctx: &egui::Context, sid: Uuid) {
        let new_state = if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
            session.profile.local_resources.audio_recording =
                !session.profile.local_resources.audio_recording;
            let on = session.profile.local_resources.audio_recording;
            if let Some(saved) = self
                .store
                .profiles
                .iter_mut()
                .find(|p| p.id == session.profile.id)
            {
                saved.local_resources.audio_recording = on;
            }
            if self.launcher.draft.id == session.profile.id {
                self.launcher.draft.local_resources.audio_recording = on;
            }
            Some(on)
        } else {
            None
        };
        if let Some(on) = new_state {
            if !self.public_mode {
                let _ = self.store.save_default();
            }
            self.reconnect_session_in_place(ctx, sid, 0, true);
            self.show_toast(
                ctx,
                true,
                if on {
                    "Microphone Passthrough ON — reconnecting to attach local mic to Windows..."
                } else {
                    "Microphone Passthrough OFF — reconnecting..."
                },
            );
        }
    }

    fn show_toast(&mut self, ctx: &egui::Context, ok: bool, msg: impl Into<String>) {
        let text = msg.into();
        if matches!(self.active_view, ActiveView::Launcher) {
            self.launcher.status_banner = Some((ok, text.clone()));
        }
        self.toast_message = Some((ok, text, Instant::now() + Duration::from_secs(3)));
        ctx.request_repaint_after(Duration::from_secs(3));
    }

    fn active_toast(&mut self) -> Option<(bool, String)> {
        if let Some((ok, msg, expires)) = &self.toast_message {
            if Instant::now() < *expires {
                return Some((*ok, msg.clone()));
            }
            self.toast_message = None;
        }
        None
    }

    fn open_mic_modal(&mut self) {
        if self.launcher.audio_input_devices.is_empty() {
            let (ins, outs) = list_local_audio_devices();
            self.launcher.audio_input_devices = ins;
            self.launcher.audio_output_devices = outs;
        }
        self.show_mic_modal = true;
    }

    fn open_quick_switch(&mut self) {
        if self.app_locked {
            return;
        }
        self.show_quick_switch = true;
        self.quick_switch_query.clear();
        self.quick_switch_selected = 0;
        self.quick_switch_focus_needed = true;
    }

    fn trigger_lock(&mut self, ctx: &egui::Context, from_idle: bool) {
        if !self.store.lock.is_actively_configured() {
            self.show_toast(
                ctx,
                false,
                "Configure a Master PIN or Windows Hello in Help → App Lock first.",
            );
            return;
        }
        self.app_locked = true;
        self.lock_pin_input.clear();
        self.lock_error = None;
        self.lock_focus_needed = true;
        self.hello_auto_triggered = false;
        self.show_quick_switch = false;
        self.show_help_modal = false;
        self.show_lock_settings_modal = false;
        self.show_snippets_modal = false;
        self.show_vault_modal = false;
        self.show_mic_modal = false;
        self.show_trusted_certs_modal = false;
        self.show_clear_data_confirm = false;
        self.kbd_hook.set_mode(HookCaptureMode::Off);
        let _ = self.kbd_hook.drain_events();
        for s in &mut self.sessions {
            s.release_all_input();
            if let Some(rec) = s.recorder.take() {
                rec.abort();
            }
        }
        if from_idle && self.store.lock.disconnect_on_idle_lock {
            if let Some(mut conn) = self.connecting_session.take() {
                conn.disconnect();
            }
            for mut s in self.sessions.drain(..) {
                s.disconnect();
            }
            self.active_view = ActiveView::Launcher;
            if self.is_fullscreen {
                self.is_fullscreen = false;
                ctx.send_viewport_cmd(ViewportCommand::Fullscreen(false));
            }
            let sz = self.desired_launcher_size();
            self.ensure_compact_size(ctx, sz);
        }
        self.sync_window_title(ctx);
    }

    fn trigger_windows_hello(&mut self, ctx: &egui::Context) {
        if self.hello_pending || !self.hello_available {
            return;
        }
        self.hello_pending = true;
        self.lock_error = None;
        let tx = self.hello_tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let res = prompt_windows_hello("Unlock Rustop Remote Desktop");
            let _ = tx.send(res);
            ctx_clone.request_repaint();
        });
    }

    fn copy_screenshot_for_session(&mut self, ctx: &egui::Context, sid: Uuid) {
        if let Some(session) = self.sessions.iter().find(|s| s.id == sid) {
            match session.copy_screenshot_to_clipboard() {
                Ok((w, h)) => {
                    self.show_toast(
                        ctx,
                        true,
                        format!("Copied screenshot ({w}×{h}) to clipboard"),
                    );
                }
                Err(err) => {
                    self.show_toast(ctx, false, format!("Copy screenshot failed: {err}"));
                }
            }
        }
    }

    fn type_clipboard_for_session(&mut self, ctx: &egui::Context, sid: Uuid) {
        let clip_text = match arboard::Clipboard::new().and_then(|mut cb| cb.get_text()) {
            Ok(t) => t,
            Err(err) => {
                self.show_toast(ctx, false, format!("Could not read clipboard text: {err}"));
                return;
            }
        };
        if clip_text.is_empty() {
            self.show_toast(ctx, false, "Clipboard is empty — nothing to type.");
            return;
        }
        let rt_handle = self.rt.handle().clone();
        if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
            let typed = session.type_text_as_keystrokes(&rt_handle, &clip_text);
            if typed == 0 {
                self.show_toast(ctx, false, "Clipboard had no typeable characters.");
            } else {
                self.show_toast(
                    ctx,
                    true,
                    format!("Typing {typed} character(s) as keystrokes (Esc to stop)"),
                );
            }
        }
    }

    fn credentials_for_profile(&self, profile: &ConnectionProfile) -> SessionCredentials {
        let matches_draft = self.launcher.draft.id == profile.id
            || self.launcher.draft.general.resolved_host_port()
                == profile.general.resolved_host_port();
        let rdp_password = CredentialStore::get_rdp_password(profile.id).unwrap_or_else(|| {
            if matches_draft {
                self.launcher.password_input.clone()
            } else {
                String::new()
            }
        });
        let gateway_password =
            CredentialStore::get_gateway_password(profile.id).unwrap_or_else(|| {
                if matches_draft {
                    self.launcher.gateway_password_input.clone()
                } else {
                    String::new()
                }
            });
        let wg_priv = profile
            .advanced
            .wireguard
            .saved_tunnel_id
            .and_then(CredentialStore::get_wg_tunnel_private_key)
            .or_else(|| CredentialStore::get_wg_private_key(profile.id))
            .unwrap_or_else(|| {
                if matches_draft {
                    self.launcher.wg_secrets.private_key.clone()
                } else {
                    String::new()
                }
            });
        let wg_psk = profile
            .advanced
            .wireguard
            .saved_tunnel_id
            .and_then(CredentialStore::get_wg_tunnel_preshared_key)
            .or_else(|| CredentialStore::get_wg_preshared_key(profile.id))
            .unwrap_or_else(|| {
                if matches_draft {
                    self.launcher.wg_secrets.preshared_key.clone()
                } else {
                    String::new()
                }
            });
        let ssh_secrets = SshJumpSecrets {
            password: CredentialStore::get_ssh_password(profile.id).unwrap_or_else(|| {
                if matches_draft {
                    self.launcher.ssh_secrets.password.clone()
                } else {
                    String::new()
                }
            }),
            key_passphrase: CredentialStore::get_ssh_key_passphrase(profile.id).unwrap_or_else(
                || {
                    if matches_draft {
                        self.launcher.ssh_secrets.key_passphrase.clone()
                    } else {
                        String::new()
                    }
                },
            ),
        };
        SessionCredentials {
            rdp_password,
            gateway_password,
            wireguard_secrets: WireGuardSecrets {
                private_key: wg_priv,
                preshared_key: wg_psk,
            },
            ssh_secrets,
        }
    }

    /// Reconnects an active tab in-place (spinning up a fresh WireGuard UDP socket + fresh RDP
    /// session while preserving tab order, display mode, and fullscreen state).
    fn reconnect_session_in_place(
        &mut self,
        ctx: &egui::Context,
        sid: Uuid,
        next_attempt: u32,
        manual_trigger: bool,
    ) {
        let Some(idx) = self.sessions.iter().position(|s| s.id == sid) else {
            return;
        };
        let profile = self.sessions[idx].profile.clone();
        let scaling_mode = self.sessions[idx].scaling_mode;
        let show_connection_bar = self.sessions[idx].show_connection_bar;
        let pin_connection_bar = self.sessions[idx].pin_connection_bar;
        let bar_x_ratio = self.sessions[idx].bar_x_ratio;
        let bar_collapsed = self.sessions[idx].bar_collapsed;
        let creds = self.credentials_for_profile(&profile);

        // If NLA requires credentials that aren't stored in keyring, prompt cleanly on Launcher
        if (profile.advanced.enable_nla
            && (creds.rdp_password.is_empty() || profile.general.username.trim().is_empty()))
            || (profile.advanced.wireguard.is_active()
                && creds.wireguard_secrets.private_key.trim().is_empty())
        {
            if manual_trigger {
                self.close_session(ctx, sid);
                self.initiate_connect(ctx, profile, creds, None);
            } else {
                self.sessions[idx].auto_reconnect_next_at = None;
                self.sessions[idx].auto_reconnect_cancelled = true;
            }
            return;
        }

        let ctx_clone = ctx.clone();
        let repaint_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            ctx_clone.request_repaint();
        });

        match ActiveSession::start(
            profile,
            creds,
            self.rt.handle(),
            Arc::clone(&self.trusted_certs),
            self.cert_prompt_tx.clone(),
            repaint_cb,
        ) {
            Ok(mut fresh) => {
                fresh.scaling_mode = scaling_mode;
                fresh.show_connection_bar = show_connection_bar;
                fresh.pin_connection_bar = pin_connection_bar;
                fresh.bar_x_ratio = bar_x_ratio;
                fresh.bar_collapsed = bar_collapsed;
                fresh.auto_reconnect_attempt = next_attempt;
                // Keep `was_connected` true so subsequent failed reconnect attempts keep retrying
                // up to `auto_reconnect_max_attempts`!
                if let Ok(mut st) = fresh.shared.lock() {
                    st.was_connected = true;
                }
                let new_id = fresh.id;
                let mut old = std::mem::replace(&mut self.sessions[idx], fresh);
                old.disconnect();
                if self.active_view == ActiveView::Session(sid) {
                    self.active_view = ActiveView::Session(new_id);
                }
                self.sync_window_title(ctx);
                if manual_trigger {
                    self.show_toast(ctx, true, "Reconnecting session...");
                }
            }
            Err(err) => {
                warn!(%err, "In-place session reconnect failed");
                if let Ok(mut st) = self.sessions[idx].shared.lock() {
                    st.state = SessionState::Failed(format!("Reconnect error: {err:#}"));
                    st.unexpected_disconnect = true;
                }
                self.sessions[idx].auto_reconnect_attempt = next_attempt;
                self.sessions[idx].auto_reconnect_next_at = None;
            }
        }
    }

    /// Automatically checks local + wire-level `AUDIO_INPUT` (`MS-RDPEAI`) microphone status
    /// on connected sessions and notifies the user cleanly if remote Windows hasn't opened the mic.
    fn poll_mic_status(&mut self, ctx: &egui::Context) {
        let mut toast_to_show: Option<(bool, String)> = None;
        let mut need_delayed_repaint = false;

        for session in &self.sessions {
            if !session.profile.local_resources.audio_recording {
                continue;
            }
            let (state, mic_status, local_mic, connected_at) = {
                let st = session.shared.lock().unwrap_or_else(|e| e.into_inner());
                (
                    st.state.clone(),
                    st.mic_status.clone(),
                    st.local_mic_name.clone(),
                    st.connected_at,
                )
            };
            if state != SessionState::Connected {
                continue;
            }
            match mic_status {
                MicChannelStatus::Negotiated | MicChannelStatus::Capturing => {
                    if self.mic_active_notified.insert(session.id) {
                        let dev = local_mic.as_deref().unwrap_or("System Default");
                        toast_to_show =
                            Some((true, format!("Microphone active on remote Windows ({dev})")));
                    }
                }
                MicChannelStatus::NoLocalMic => {
                    if self.mic_check_notified.insert(session.id) {
                        toast_to_show = Some((
                            false,
                            "Mic passthrough ON, but no local microphone found — click 'Mic' to check."
                                .to_owned(),
                        ));
                    }
                }
                MicChannelStatus::Error(err) => {
                    if self.mic_check_notified.insert(session.id) {
                        toast_to_show = Some((
                            false,
                            format!("Microphone error: {err} — click 'Mic' for setup & fixes."),
                        ));
                    }
                }
                MicChannelStatus::Requested => {
                    if let Some(t) = connected_at {
                        if t.elapsed() >= Duration::from_secs(5) {
                            if self.mic_check_notified.insert(session.id) {
                                toast_to_show = Some((
                                    false,
                                    "Mic requested — if Windows shows no input device, click 'Mic' to check / auto-enable."
                                        .to_owned(),
                                ));
                            }
                        } else {
                            need_delayed_repaint = true;
                        }
                    }
                }
                MicChannelStatus::Disabled => {}
            }
        }

        if need_delayed_repaint {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        if let Some((ok, msg)) = toast_to_show {
            self.show_toast(ctx, ok, msg);
        }
    }

    /// Drives WireGuard-aware exponential-backoff auto-reconnect (`2s -> 4s -> 8s -> 15s`)
    /// for any live tab whose connection dropped unexpectedly (sleep, Wi-Fi change, tunnel drop).
    fn poll_session_auto_reconnect(&mut self, ctx: &egui::Context) {
        let mut due_reconnects: Vec<(Uuid, u32)> = Vec::new();
        let now = Instant::now();

        for session in &mut self.sessions {
            let (state, was_connected, unexpected) = {
                let st = session.shared.lock().unwrap_or_else(|e| e.into_inner());
                (st.state.clone(), st.was_connected, st.unexpected_disconnect)
            };

            match state {
                SessionState::Connected => {
                    session.auto_reconnect_attempt = 0;
                    session.auto_reconnect_next_at = None;
                    session.auto_reconnect_cancelled = false;
                }
                SessionState::Disconnected(msg) | SessionState::Failed(msg) => {
                    let eligible = session.profile.experience.auto_reconnect
                        && was_connected
                        && unexpected
                        && !session.user_disconnected
                        && !session.auto_reconnect_cancelled
                        && classify_auth_failure(&msg).is_none();

                    if !eligible {
                        session.auto_reconnect_next_at = None;
                        continue;
                    }

                    let max_attempts = session
                        .profile
                        .experience
                        .auto_reconnect_max_attempts
                        .max(1);
                    if session.auto_reconnect_attempt >= max_attempts {
                        session.auto_reconnect_next_at = None;
                        continue;
                    }

                    if let Some(next_at) = session.auto_reconnect_next_at {
                        if now >= next_at {
                            session.auto_reconnect_next_at = None;
                            due_reconnects.push((session.id, session.auto_reconnect_attempt + 1));
                        }
                    } else {
                        const BACKOFF_SECS: [u64; 4] = [2, 4, 8, 15];
                        let delay_s =
                            BACKOFF_SECS[(session.auto_reconnect_attempt as usize).min(3)];
                        session.auto_reconnect_next_at = Some(now + Duration::from_secs(delay_s));
                        ctx.request_repaint_after(Duration::from_millis(250));
                    }
                }
                _ => {}
            }
        }

        for (sid, next_attempt) in due_reconnects {
            info!(%sid, attempt = next_attempt, "Triggering WireGuard-aware in-place auto-reconnect");
            self.reconnect_session_in_place(ctx, sid, next_attempt, false);
        }
    }

    fn toggle_capture_protection(&mut self, ctx: &egui::Context) {
        self.store.protect_from_capture = !self.store.protect_from_capture;
        self.capture_reapply_frames = 3;
        self.last_applied_capture_protection = None;
        let status = apply_capture_protection(self.store.protect_from_capture);
        if !self.public_mode {
            let _ = self.store.save_default();
        }
        self.sync_window_title(ctx);
        if self.store.protect_from_capture {
            if status.os_supported {
                self.launcher.status_banner = Some((
                    true,
                    "Screen Capture Shield ON — Rustop is hidden/blacked out from screensharing & screenshots."
                        .to_owned(),
                ));
            } else {
                self.launcher.status_banner = Some((
                    true,
                    "Privacy Shield ON — window title redacted (enable Hide IP to mask addresses on screen)."
                        .to_owned(),
                ));
            }
        } else {
            self.launcher.status_banner = Some((
                true,
                "Screen Capture Shield OFF — normal screensharing restored.".to_owned(),
            ));
        }
    }

    fn toggle_mask_addresses(&mut self, ctx: &egui::Context) {
        self.store.mask_addresses = !self.store.mask_addresses;
        if !self.public_mode {
            let _ = self.store.save_default();
            sync_jump_list(&self.store);
        }
        self.sync_tray_menu();
        self.sync_window_title(ctx);
    }

    fn sync_window_title(&mut self, ctx: &egui::Context) {
        let desired = if self.app_locked {
            "Rustop — Locked".to_owned()
        } else {
            let session_title = match self.active_view {
                ActiveView::Session(sid) => self
                    .sessions
                    .iter()
                    .find(|s| s.id == sid)
                    .map(|s| s.title.as_str()),
                ActiveView::Wall => Some("Wall View"),
                ActiveView::Launcher => None,
            };
            safe_window_title(
                session_title,
                self.store.protect_from_capture,
                self.store.mask_addresses,
            )
        };
        if self.last_window_title != desired {
            self.last_window_title = desired.clone();
            ctx.send_viewport_cmd(ViewportCommand::Title(desired));
        }
    }

    fn sync_capture_protection(&mut self) {
        let desired = self.store.protect_from_capture;
        if self.last_applied_capture_protection != Some(desired) || self.capture_reapply_frames > 0
        {
            let status = apply_capture_protection(desired);
            if status.applied_windows > 0 || !status.os_supported {
                self.last_applied_capture_protection = Some(desired);
            }
            self.capture_reapply_frames = self.capture_reapply_frames.saturating_sub(1);
        }
    }

    fn clear_all_stored_data(&mut self, ctx: &egui::Context) {
        let mut ids: Vec<Uuid> = self.store.profiles.iter().map(|p| p.id).collect();
        for tun in &self.store.wireguard_tunnels {
            ids.push(tun.id);
        }
        if !ids.contains(&self.launcher.draft.id) {
            ids.push(self.launcher.draft.id);
        }
        let creds_removed = CredentialStore::delete_all_rustop_credentials(&ids);

        self.store.clear_all_stored_connections();
        let _ = self.store.save_default();
        clear_jump_list();
        self.sync_tray_menu();

        if let Ok(mut certs) = self.trusted_certs.lock() {
            certs.entries.clear();
            let _ = certs.save_exact_if_backed();
        }

        self.launcher.draft = ConnectionProfile::default();
        self.launcher.password_input.clear();
        self.launcher.gateway_password_input.clear();
        self.launcher.wg_secrets = WireGuardSecrets::default();
        self.launcher.wg_key_loaded_from_keyring = false;
        self.launcher.wg_paste_input.clear();
        self.launcher.wg_show_paste_box = false;
        self.launcher.wg_test_status = None;
        self.launcher.ssh_secrets = SshJumpSecrets::default();
        self.launcher.ssh_test_status = None;
        self.launcher.online_statuses.clear();
        self.launcher.password_loaded_from_keyring = false;
        self.launcher.ping_status = None;
        self.launcher.status_banner = Some((
            true,
            format!(
                "Cleared all saved profiles, recent hosts, trusted certificates, and {creds_removed} saved keyring credential(s)."
            ),
        ));
        let sz = self.desired_launcher_size();
        self.ensure_compact_size(ctx, sz);
        self.sync_window_title(ctx);
    }

    fn ensure_compact_size(&mut self, ctx: &egui::Context, target: [f32; 2]) {
        if self.sessions.is_empty() && !self.is_fullscreen && self.last_compact_size != Some(target)
        {
            self.last_compact_size = Some(target);
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(target[0], target[1])));
        }
    }

    fn desired_launcher_size(&self) -> [f32; 2] {
        if self.active_cert_prompt.is_some() {
            CERT_PROMPT_SIZE
        } else if self.pending_cred_prompt.is_some() {
            CRED_PROMPT_SIZE
        } else if self.connecting_session.is_some() {
            COMPACT_SIZE
        } else if self.launcher.show_options {
            EXPANDED_SIZE
        } else if self.launcher.draft.advanced.wireguard.is_active()
            || self.launcher.draft.advanced.ssh_jump.is_active()
        {
            [COMPACT_SIZE[0], COMPACT_SIZE[1] + 24.0]
        } else {
            COMPACT_SIZE
        }
    }

    fn apply_wireguard_conf_text(
        &mut self,
        ctx: &egui::Context,
        conf_text: &str,
        config_name: Option<String>,
    ) {
        match parse_wireguard_conf(conf_text, config_name) {
            Ok(parsed) => {
                let summary = if self.store.mask_addresses {
                    mask_host(&parsed.settings.endpoint)
                } else {
                    parsed.settings.display_summary()
                };
                self.launcher.draft.advanced.wireguard = parsed.settings;
                self.launcher.wg_secrets = parsed.secrets;
                self.launcher.wg_key_loaded_from_keyring = false;

                // Persist keys to OS Keyring right away if profile is saved & not in /public mode
                if !self.public_mode && self.launcher.draft.general.save_credentials {
                    let id = self.launcher.draft.id;
                    if CredentialStore::set_wg_private_key(
                        id,
                        &self.launcher.wg_secrets.private_key,
                    )
                    .is_ok()
                    {
                        self.launcher.wg_key_loaded_from_keyring = true;
                    }
                    if !self.launcher.wg_secrets.preshared_key.is_empty() {
                        let _ = CredentialStore::set_wg_preshared_key(
                            id,
                            &self.launcher.wg_secrets.preshared_key,
                        );
                    } else {
                        let _ = CredentialStore::delete_wg_preshared_key(id);
                    }
                }

                let msg = format!("Loaded WireGuard config ({summary}).");
                self.launcher.wg_test_status = Some((true, msg.clone()));
                self.launcher.status_banner = Some((true, msg));
                let sz = self.desired_launcher_size();
                self.ensure_compact_size(ctx, sz);
            }
            Err(err) => {
                let msg = format!("Invalid WireGuard config: {err:#}");
                self.launcher.wg_test_status = Some((false, msg.clone()));
                self.launcher.status_banner = Some((false, msg));
            }
        }
    }

    fn initiate_connect(
        &mut self,
        ctx: &egui::Context,
        profile: ConnectionProfile,
        creds: SessionCredentials,
        error_message: Option<String>,
    ) {
        let (host, _) = profile.general.resolved_host_port();
        if host.is_empty() {
            self.launcher.status_banner =
                Some((false, "Enter a remote computer name first.".to_owned()));
            return;
        }
        if profile.advanced.wireguard.is_active()
            && creds.wireguard_secrets.private_key.trim().is_empty()
        {
            self.launcher.status_banner = Some((
                false,
                "WireGuard PrivateKey is missing — open Options → Tunnels and reload your .conf file."
                    .to_owned(),
            ));
            return;
        }
        if !profile.advanced.wireguard.is_active()
            && profile.advanced.ssh_jump.is_active()
            && profile.advanced.ssh_jump.key_path.trim().is_empty()
            && creds.ssh_secrets.password.is_empty()
        {
            self.launcher.status_banner = Some((
                false,
                "SSH Jump Host needs a private key or password — check Options → Tunnels."
                    .to_owned(),
            ));
            return;
        }

        let needs_gw_pw = profile.advanced.gateway.mode != crate::profile::GatewayMode::DoNotUse
            && !profile.advanced.gateway.hostname.trim().is_empty()
            && !profile.advanced.gateway.use_same_credentials
            && creds.gateway_password.is_empty();

        // Classic mstsc.exe flow: prompt cleanly in the compact window whenever credentials are missing or failed
        if error_message.is_some()
            || profile.general.always_prompt_credentials
            || (profile.advanced.enable_nla
                && (creds.rdp_password.is_empty() || profile.general.username.trim().is_empty()))
            || needs_gw_pw
        {
            self.pending_cred_prompt = Some(PendingCredentialPrompt {
                username: profile.general.username.clone(),
                domain: profile.general.domain.clone(),
                password: if error_message.is_some() {
                    String::new()
                } else {
                    creds.rdp_password
                },
                gateway_password: creds.gateway_password,
                wireguard_secrets: creds.wireguard_secrets,
                ssh_secrets: creds.ssh_secrets,
                show_password: false,
                save_to_keyring: profile.general.save_credentials && !self.public_mode,
                needs_gateway_password: needs_gw_pw,
                error_message,
                initial_focus_done: false,
                profile,
            });
            self.ensure_compact_size(ctx, CRED_PROMPT_SIZE);
            return;
        }

        self.start_connecting_session(ctx, profile, creds);
    }

    /// Starts the background RDP handshake while keeping the compact mstsc window open.
    /// The window only expands to the full remote desktop once `SessionState::Connected` succeeds.
    fn start_connecting_session(
        &mut self,
        ctx: &egui::Context,
        mut profile: ConnectionProfile,
        creds: SessionCredentials,
    ) {
        if let Some(mut old) = self.connecting_session.take() {
            old.disconnect();
        }
        if !self.public_mode {
            let canonical_id = self.store.record_connection(&profile);
            profile.id = canonical_id;
            if self.launcher.draft.general.resolved_host_port()
                == profile.general.resolved_host_port()
            {
                self.launcher.draft.id = canonical_id;
                self.launcher.draft.general.username = profile.general.username.clone();
                self.launcher.draft.general.domain = profile.general.domain.clone();
                self.launcher.draft.general.save_credentials = profile.general.save_credentials;
            }
            if let Err(err) = self.store.save_default() {
                warn!(%err, "Failed to persist last-connected profile");
            }
            sync_jump_list(&self.store);
        }

        let ctx_clone = ctx.clone();
        let repaint_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            ctx_clone.request_repaint();
        });

        match ActiveSession::start(
            profile,
            creds,
            self.rt.handle(),
            Arc::clone(&self.trusted_certs),
            self.cert_prompt_tx.clone(),
            repaint_cb,
        ) {
            Ok(session) => {
                info!(sid = %session.id, title = %session.title, "Starting RDP handshake in compact window");
                self.connecting_session = Some(session);
                self.launcher.status_banner = None;
                self.ensure_compact_size(ctx, COMPACT_SIZE);
            }
            Err(err) => {
                error!(%err, "Failed to start RDP session");
                self.launcher.status_banner = Some((false, format!("Connection error: {err:#}")));
            }
        }
    }

    /// Polls `connecting_session`: promotes to full desktop viewer on Connected,
    /// re-prompts credentials on Logon Failure, or returns cleanly to Launcher on error.
    fn poll_connecting_session(&mut self, ctx: &egui::Context) {
        let Some(state) = self.connecting_session.as_ref().map(|s| {
            s.shared
                .lock()
                .map(|st| st.state.clone())
                .unwrap_or(SessionState::Connecting)
        }) else {
            return;
        };

        match state {
            SessionState::Connected => {
                if let Some(session) = self.connecting_session.take() {
                    let sid = session.id;
                    let title = if self.store.mask_addresses {
                        "Protected Host".to_owned()
                    } else {
                        session.title.clone()
                    };
                    let wants_fullscreen = session.profile.display.fullscreen;
                    let (w, h) = session.profile.display.sanitized_dimensions();

                    info!(%sid, %title, "RDP connected — opening remote desktop viewport");
                    self.sessions.push(session);
                    self.active_view = ActiveView::Session(sid);
                    self.last_compact_size = None;
                    self.sync_window_title(ctx);
                    if wants_fullscreen {
                        let win_w = f32::from(w).clamp(800.0, 1366.0);
                        let win_h = (f32::from(h) + 28.0).clamp(540.0, 820.0);
                        self.last_windowed_session_size = Vec2::new(win_w, win_h);
                        self.is_fullscreen = true;
                        ctx.send_viewport_cmd(ViewportCommand::Fullscreen(true));
                        if self.store.protect_from_capture {
                            self.capture_reapply_frames = 3;
                        }
                    } else {
                        let win_w = f32::from(w).clamp(800.0, 1366.0);
                        let win_h = (f32::from(h) + 28.0).clamp(540.0, 820.0);
                        self.last_windowed_session_size = Vec2::new(win_w, win_h);
                        ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(win_w, win_h)));
                    }
                }
            }
            SessionState::Failed(err_msg) | SessionState::Disconnected(err_msg) => {
                if let Some(mut failed) = self.connecting_session.take() {
                    let profile = failed.profile.clone();
                    failed.disconnect();

                    // Dismiss any stale cert prompt belonging to this aborted connection
                    if self
                        .active_cert_prompt
                        .as_ref()
                        .is_some_and(|p| p.session_id == failed.id)
                    {
                        self.active_cert_prompt = None;
                    }

                    // 1:1 mstsc.exe behavior: wrong username/password immediately re-opens credential prompt!
                    if let Some(friendly_auth_msg) = classify_auth_failure(&err_msg) {
                        let mut creds = self.credentials_for_profile(&profile);
                        creds.rdp_password.clear();
                        self.initiate_connect(ctx, profile, creds, Some(friendly_auth_msg));
                    } else {
                        self.launcher.status_banner = Some((false, err_msg));
                        let sz = self.desired_launcher_size();
                        self.ensure_compact_size(ctx, sz);
                    }
                }
            }
            SessionState::Connecting
            | SessionState::Authenticating
            | SessionState::Reconnecting { .. } => {}
        }
    }

    fn cancel_connecting_session(&mut self, ctx: &egui::Context) {
        if let Some(prompt) = self.active_cert_prompt.take() {
            let _ = prompt.responder.send(CertTrustDecision::Reject);
        }
        if let Some(mut session) = self.connecting_session.take() {
            session.disconnect();
        }
        let sz = self.desired_launcher_size();
        self.ensure_compact_size(ctx, sz);
    }

    fn close_session(&mut self, ctx: &egui::Context, sid: Uuid) {
        self.mic_check_notified.remove(&sid);
        self.mic_active_notified.remove(&sid);
        if let Some(idx) = self.sessions.iter().position(|s| s.id == sid) {
            let mut removed = self.sessions.remove(idx);
            removed.disconnect();
        }
        if self.active_view == ActiveView::Session(sid) {
            if let Some(last) = self.sessions.last() {
                self.active_view = ActiveView::Session(last.id);
            } else {
                self.active_view = ActiveView::Launcher;
                if self.is_fullscreen {
                    self.is_fullscreen = false;
                    ctx.send_viewport_cmd(ViewportCommand::Fullscreen(false));
                    if self.store.protect_from_capture {
                        self.capture_reapply_frames = 3;
                    }
                }
                let sz = self.desired_launcher_size();
                self.ensure_compact_size(ctx, sz);
            }
            self.sync_window_title(ctx);
        }
    }

    fn save_current_profile(&mut self, create_new_if_different: bool) {
        let mut p = self.launcher.draft.clone();
        if create_new_if_different
            && self.store.profiles.iter().any(|existing| {
                existing.id == p.id && !existing.name.eq_ignore_ascii_case(p.name.trim())
            })
        {
            p.id = Uuid::new_v4();
            self.launcher.draft.id = p.id;
        }
        if p.name.trim().is_empty() {
            p.name = p.display_title();
        }
        self.launcher.draft.name = p.name.clone();
        self.store.upsert_profile(p.clone());

        if p.general.save_credentials && !self.public_mode {
            if !self.launcher.password_input.is_empty() {
                match CredentialStore::set_rdp_password(p.id, &self.launcher.password_input) {
                    Ok(()) => self.launcher.password_loaded_from_keyring = true,
                    Err(err) => {
                        self.launcher.status_banner = Some((
                            false,
                            format!("Profile saved, but OS Keyring failed: {err}"),
                        ));
                    }
                }
            }
            if !self.launcher.gateway_password_input.is_empty() {
                let _ = CredentialStore::set_gateway_password(
                    p.id,
                    &self.launcher.gateway_password_input,
                );
            }
            if !self.launcher.wg_secrets.private_key.is_empty()
                && CredentialStore::set_wg_private_key(p.id, &self.launcher.wg_secrets.private_key)
                    .is_ok()
            {
                self.launcher.wg_key_loaded_from_keyring = true;
            }
            if !self.launcher.wg_secrets.preshared_key.is_empty() {
                let _ = CredentialStore::set_wg_preshared_key(
                    p.id,
                    &self.launcher.wg_secrets.preshared_key,
                );
            } else {
                let _ = CredentialStore::delete_wg_preshared_key(p.id);
            }
            if !self.launcher.ssh_secrets.password.is_empty() {
                let _ =
                    CredentialStore::set_ssh_password(p.id, &self.launcher.ssh_secrets.password);
            }
            if !self.launcher.ssh_secrets.key_passphrase.is_empty() {
                let _ = CredentialStore::set_ssh_key_passphrase(
                    p.id,
                    &self.launcher.ssh_secrets.key_passphrase,
                );
            }
        }

        match self.store.save_default() {
            Ok(()) => {
                if !self.public_mode {
                    sync_jump_list(&self.store);
                }
                self.sync_tray_menu();
                self.launcher.status_banner =
                    Some((true, format!("Saved profile '{}'.", p.display_title())));
            }
            Err(err) => {
                self.launcher.status_banner =
                    Some((false, format!("Failed to save profiles: {err}")));
            }
        }
    }

    fn handle_launcher_actions(&mut self, ctx: &egui::Context, actions: Vec<LauncherAction>) {
        for action in actions {
            match action {
                LauncherAction::Connect => {
                    let mut profile = self.launcher.draft.clone();
                    let (host, port) = profile.general.resolved_host_port();
                    // Align with any existing saved profile for this host:port so keyring credentials match
                    if !self.public_mode
                        && let Some(existing) = self.store.find_by_host_port(&host, port)
                    {
                        profile.id = existing.id;
                        self.launcher.draft.id = existing.id;
                        if profile.general.username.trim().is_empty()
                            && !existing.general.username.trim().is_empty()
                        {
                            profile.general.username = existing.general.username.clone();
                            profile.general.domain = existing.general.domain.clone();
                            self.launcher.draft.general.username =
                                existing.general.username.clone();
                            self.launcher.draft.general.domain = existing.general.domain.clone();
                        }
                        if self.launcher.password_input.is_empty()
                            && let Some(saved_pw) = CredentialStore::get_rdp_password(existing.id)
                        {
                            self.launcher.password_input = saved_pw;
                            self.launcher.password_loaded_from_keyring = true;
                        }
                        if self.launcher.wg_secrets.private_key.is_empty()
                            && let Some(saved_wg) = CredentialStore::get_wg_private_key(existing.id)
                        {
                            self.launcher.wg_secrets.private_key = saved_wg;
                            self.launcher.wg_secrets.preshared_key =
                                CredentialStore::get_wg_preshared_key(existing.id)
                                    .unwrap_or_default();
                            self.launcher.wg_key_loaded_from_keyring = true;
                        }
                    }
                    let pw = self.launcher.password_input.clone();
                    let gw_pw = self.launcher.gateway_password_input.clone();
                    let mut wg_sec = self.launcher.wg_secrets.clone();
                    if wg_sec.private_key.is_empty()
                        && let Some(tid) = profile.advanced.wireguard.saved_tunnel_id
                        && let Some(k) = CredentialStore::get_wg_tunnel_private_key(tid)
                    {
                        wg_sec.private_key = k;
                        wg_sec.preshared_key =
                            CredentialStore::get_wg_tunnel_preshared_key(tid).unwrap_or_default();
                    }
                    let ssh_sec = self.launcher.ssh_secrets.clone();
                    if profile.general.save_credentials && !self.public_mode && !pw.is_empty() {
                        if let Err(err) = CredentialStore::set_rdp_password(profile.id, &pw) {
                            warn!(%err, "Failed to save RDP password to OS Keyring");
                        } else {
                            self.launcher.password_loaded_from_keyring = true;
                        }
                    }
                    if profile.general.save_credentials && !self.public_mode && !gw_pw.is_empty() {
                        let _ = CredentialStore::set_gateway_password(profile.id, &gw_pw);
                    }
                    if profile.general.save_credentials
                        && !self.public_mode
                        && !wg_sec.private_key.is_empty()
                        && CredentialStore::set_wg_private_key(profile.id, &wg_sec.private_key)
                            .is_ok()
                    {
                        self.launcher.wg_key_loaded_from_keyring = true;
                        if !wg_sec.preshared_key.is_empty() {
                            let _ = CredentialStore::set_wg_preshared_key(
                                profile.id,
                                &wg_sec.preshared_key,
                            );
                        }
                    }
                    if profile.general.save_credentials && !self.public_mode {
                        if !ssh_sec.password.is_empty() {
                            let _ =
                                CredentialStore::set_ssh_password(profile.id, &ssh_sec.password);
                        }
                        if !ssh_sec.key_passphrase.is_empty() {
                            let _ = CredentialStore::set_ssh_key_passphrase(
                                profile.id,
                                &ssh_sec.key_passphrase,
                            );
                        }
                    }
                    self.initiate_connect(
                        ctx,
                        profile,
                        SessionCredentials {
                            rdp_password: pw,
                            gateway_password: gw_pw,
                            wireguard_secrets: wg_sec,
                            ssh_secrets: ssh_sec,
                        },
                        None,
                    );
                }
                LauncherAction::ComputerChanged => {
                    let typed_computer = self.launcher.draft.general.computer.clone();
                    let (host, port) = self.launcher.draft.general.resolved_host_port();
                    if let Some(matched) = self.store.find_by_host_port(&host, port).cloned() {
                        if matched.id != self.launcher.draft.id {
                            self.launcher.draft = matched;
                            self.launcher.draft.general.computer = typed_computer;
                            self.launcher.ping_status = None;
                            self.launcher.status_banner = None;
                            if !self.public_mode {
                                load_keyring_passwords_into_launcher(&mut self.launcher);
                            }
                        }
                    } else if self
                        .store
                        .profiles
                        .iter()
                        .any(|p| p.id == self.launcher.draft.id)
                    {
                        // User switched to a different host — detach from the previous profile
                        // so saved credentials for the old host are never reused on the new host.
                        self.launcher.draft.id = Uuid::new_v4();
                        self.launcher.draft.name.clear();
                        self.launcher.draft.general.username.clear();
                        self.launcher.draft.general.domain.clear();
                        self.launcher.password_input.clear();
                        self.launcher.gateway_password_input.clear();
                        self.launcher.password_loaded_from_keyring = false;
                        self.launcher.ping_status = None;
                    }
                    let sz = self.desired_launcher_size();
                    self.ensure_compact_size(ctx, sz);
                }
                LauncherAction::SaveProfile => self.save_current_profile(false),
                LauncherAction::SaveProfileAs => self.save_current_profile(true),
                LauncherAction::NewProfile => {
                    self.launcher.draft = ConnectionProfile::default();
                    self.launcher.password_input.clear();
                    self.launcher.gateway_password_input.clear();
                    self.launcher.wg_secrets = WireGuardSecrets::default();
                    self.launcher.wg_key_loaded_from_keyring = false;
                    self.launcher.wg_paste_input.clear();
                    self.launcher.wg_show_paste_box = false;
                    self.launcher.wg_test_status = None;
                    self.launcher.password_loaded_from_keyring = false;
                    self.launcher.ping_status = None;
                    self.launcher.status_banner = None;
                    let sz = self.desired_launcher_size();
                    self.ensure_compact_size(ctx, sz);
                }
                LauncherAction::SelectProfile(id) => {
                    if let Some(p) = self.store.profiles.iter().find(|p| p.id == id).cloned() {
                        self.launcher.draft = p;
                        self.launcher.ping_status = None;
                        self.launcher.wg_test_status = None;
                        self.launcher.status_banner = None;
                        load_keyring_passwords_into_launcher(&mut self.launcher);
                        let sz = self.desired_launcher_size();
                        self.ensure_compact_size(ctx, sz);
                    }
                }
                LauncherAction::DeleteProfile(id) => {
                    if let Some(removed) = self.store.remove_profile(id) {
                        CredentialStore::delete_all_for_profile(id);
                        let _ = self.store.save_default();
                        if !self.public_mode {
                            sync_jump_list(&self.store);
                        }
                        if self.launcher.draft.id == id {
                            self.launcher.draft =
                                self.store.profiles.first().cloned().unwrap_or_default();
                            load_keyring_passwords_into_launcher(&mut self.launcher);
                        }
                        self.launcher.status_banner = Some((
                            true,
                            format!("Deleted profile '{}'.", removed.display_title()),
                        ));
                    }
                }
                LauncherAction::ToggleFavorite(id) => {
                    if let Some(p) = self.store.profiles.iter_mut().find(|p| p.id == id) {
                        p.favorite = !p.favorite;
                        if self.launcher.draft.id == id {
                            self.launcher.draft.favorite = p.favorite;
                        }
                        let _ = self.store.save_default();
                        if !self.public_mode {
                            sync_jump_list(&self.store);
                        }
                    }
                }
                LauncherAction::ImportRdpFile => {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("Remote Desktop Connection", &["rdp"])
                        .pick_file()
                    {
                        match import_rdp_file(&path) {
                            Ok(profile) => {
                                let name = profile.display_title();
                                self.launcher.draft = profile;
                                self.launcher.password_input.clear();
                                self.launcher.password_loaded_from_keyring = false;
                                self.launcher.status_banner =
                                    Some((true, format!("Loaded .rdp settings for '{name}'.")));
                            }
                            Err(err) => {
                                self.launcher.status_banner =
                                    Some((false, format!("Open failed: {err}")));
                            }
                        }
                    }
                }
                LauncherAction::ExportRdpFile => {
                    let default_name = format!(
                        "{}.rdp",
                        self.launcher
                            .draft
                            .display_title()
                            .replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_")
                    );
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("Remote Desktop Connection", &["rdp"])
                        .set_file_name(&default_name)
                        .save_file()
                    {
                        match export_rdp_file(&self.launcher.draft, &path) {
                            Ok(()) => {
                                self.launcher.status_banner =
                                    Some((true, format!("Saved .rdp file to {}", path.display())));
                            }
                            Err(err) => {
                                self.launcher.status_banner =
                                    Some((false, format!("Save failed: {err}")));
                            }
                        }
                    }
                }
                LauncherAction::TestPing => {
                    let (host, port) = self.launcher.draft.general.resolved_host_port();
                    if host.is_empty() {
                        self.launcher.ping_status =
                            Some((false, "Enter a computer first.".to_owned()));
                    } else if self.launcher.draft.advanced.wireguard.is_active() {
                        self.launcher.ping_status =
                            Some((true, "Pinging via WireGuard...".to_owned()));
                        let tx = self.ping_tx.clone();
                        let ctx_clone = ctx.clone();
                        let wg = self.launcher.draft.advanced.wireguard.clone();
                        let wg_sec = self.launcher.wg_secrets.clone();
                        self.rt.spawn(async move {
                            let res = match probe_wireguard_tunnel(
                                &wg,
                                &wg_sec,
                                &host,
                                port,
                                Duration::from_secs(10),
                            )
                            .await
                            {
                                Ok((hs_rtt, Some(tcp_rtt))) => (
                                    true,
                                    format!(
                                        "OK via WireGuard (WG {:.0} ms, RDP {:.0} ms)",
                                        hs_rtt.as_secs_f64() * 1000.0,
                                        tcp_rtt.as_secs_f64() * 1000.0
                                    ),
                                ),
                                Ok((hs_rtt, None)) => (
                                    true,
                                    format!(
                                        "WireGuard OK ({:.0} ms)",
                                        hs_rtt.as_secs_f64() * 1000.0
                                    ),
                                ),
                                Err(err) => (false, format!("{err:#}")),
                            };
                            let _ = tx.send(res);
                            ctx_clone.request_repaint();
                        });
                    } else {
                        self.launcher.ping_status = Some((true, "Pinging...".to_owned()));
                        let tx = self.ping_tx.clone();
                        let ctx_clone = ctx.clone();
                        std::thread::spawn(move || {
                            let res = match probe_tcp_latency(&host, port, Duration::from_secs(3)) {
                                Ok(rtt) => {
                                    (true, format!("OK ({:.1} ms)", rtt.as_secs_f64() * 1000.0))
                                }
                                Err(err) => (false, format!("{err}")),
                            };
                            let _ = tx.send(res);
                            ctx_clone.request_repaint();
                        });
                    }
                }
                LauncherAction::LoadWireGuardConf => {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("WireGuard Config", &["conf", "wg", "txt"])
                        .pick_file()
                    {
                        match std::fs::read_to_string(&path) {
                            Ok(text) => {
                                let name =
                                    path.file_name().and_then(|n| n.to_str()).map(str::to_owned);
                                self.apply_wireguard_conf_text(ctx, &text, name);
                            }
                            Err(err) => {
                                let msg = format!("Could not read WireGuard file: {err}");
                                self.launcher.wg_test_status = Some((false, msg.clone()));
                                self.launcher.status_banner = Some((false, msg));
                            }
                        }
                    }
                }
                LauncherAction::ApplyWireGuardConfText(text) => {
                    self.apply_wireguard_conf_text(ctx, &text, Some("pasted.conf".to_owned()));
                }
                LauncherAction::RemoveWireGuardConf => {
                    let id = self.launcher.draft.id;
                    let _ = CredentialStore::delete_wg_private_key(id);
                    let _ = CredentialStore::delete_wg_preshared_key(id);
                    self.launcher.draft.advanced.wireguard = Default::default();
                    self.launcher.wg_secrets = WireGuardSecrets::default();
                    self.launcher.wg_key_loaded_from_keyring = false;
                    self.launcher.wg_test_status =
                        Some((true, "Removed WireGuard config.".to_owned()));
                    let sz = self.desired_launcher_size();
                    self.ensure_compact_size(ctx, sz);
                }
                LauncherAction::TestWireGuard => {
                    let wg = self.launcher.draft.advanced.wireguard.clone();
                    let wg_sec = self.launcher.wg_secrets.clone();
                    if !wg.is_configured() || wg_sec.private_key.trim().is_empty() {
                        self.launcher.wg_test_status =
                            Some((false, "Load a valid WireGuard .conf file first.".to_owned()));
                    } else {
                        let (target_host, target_port) =
                            self.launcher.draft.general.resolved_host_port();
                        let tx = self.wg_test_tx.clone();
                        let ctx_clone = ctx.clone();
                        self.launcher.wg_test_status =
                            Some((true, "Running WireGuard handshake...".to_owned()));
                        self.rt.spawn(async move {
                            let res = match probe_wireguard_tunnel(
                                &wg,
                                &wg_sec,
                                &target_host,
                                target_port,
                                Duration::from_secs(10),
                            )
                            .await
                            {
                                Ok((hs_rtt, Some(tcp_rtt))) => (
                                    true,
                                    format!(
                                        "WireGuard handshake OK ({:.0} ms) → target reachable ({:.0} ms)",
                                        hs_rtt.as_secs_f64() * 1000.0,
                                        tcp_rtt.as_secs_f64() * 1000.0
                                    ),
                                ),
                                Ok((hs_rtt, None)) => (
                                    true,
                                    format!(
                                        "WireGuard handshake OK ({:.0} ms)",
                                        hs_rtt.as_secs_f64() * 1000.0
                                    ),
                                ),
                                Err(err) => (false, format!("{err:#}")),
                            };
                            let _ = tx.send(res);
                            ctx_clone.request_repaint();
                        });
                    }
                }
                LauncherAction::SaveReusableWireGuardTunnel(name) => {
                    let clean_name = if name.trim().is_empty() {
                        "Saved WireGuard Tunnel".to_owned()
                    } else {
                        name.trim().to_owned()
                    };
                    let mut settings = self.launcher.draft.advanced.wireguard.clone();
                    settings.enabled = true;
                    settings.config_name = clean_name.clone();
                    let existing_id = self
                        .store
                        .wireguard_tunnels
                        .iter()
                        .find(|t| t.name.eq_ignore_ascii_case(&clean_name))
                        .map(|t| t.id);
                    let tid = existing_id.unwrap_or_else(Uuid::new_v4);
                    settings.saved_tunnel_id = Some(tid);

                    if !self.public_mode {
                        let _ = CredentialStore::set_wg_tunnel_private_key(
                            tid,
                            &self.launcher.wg_secrets.private_key,
                        );
                        if !self.launcher.wg_secrets.preshared_key.is_empty() {
                            let _ = CredentialStore::set_wg_tunnel_preshared_key(
                                tid,
                                &self.launcher.wg_secrets.preshared_key,
                            );
                        } else {
                            let _ = CredentialStore::delete_wg_tunnel_preshared_key(tid);
                        }
                    }

                    let tun = SavedWireGuardTunnel {
                        id: tid,
                        name: clean_name.clone(),
                        settings: settings.clone(),
                    };
                    if let Some(ex) = self
                        .store
                        .wireguard_tunnels
                        .iter_mut()
                        .find(|t| t.id == tid)
                    {
                        *ex = tun;
                    } else {
                        self.store.wireguard_tunnels.push(tun);
                    }
                    self.launcher.draft.advanced.wireguard = settings;
                    self.launcher.wg_save_tunnel_name.clear();
                    self.launcher.wg_key_loaded_from_keyring = true;
                    if !self.public_mode {
                        let _ = self.store.save_default();
                    }
                    self.launcher.wg_test_status = Some((
                        true,
                        format!("Saved reusable WireGuard tunnel '{clean_name}'."),
                    ));
                }
                LauncherAction::SelectReusableWireGuardTunnel(choice) => {
                    if let Some(tid) = choice {
                        if let Some(tun) = self
                            .store
                            .wireguard_tunnels
                            .iter()
                            .find(|t| t.id == tid)
                            .cloned()
                        {
                            let mut s = tun.settings;
                            s.saved_tunnel_id = Some(tid);
                            s.enabled = true;
                            self.launcher.draft.advanced.wireguard = s;
                            if let Some(k) = CredentialStore::get_wg_tunnel_private_key(tid) {
                                self.launcher.wg_secrets.private_key = k;
                                self.launcher.wg_secrets.preshared_key =
                                    CredentialStore::get_wg_tunnel_preshared_key(tid)
                                        .unwrap_or_default();
                                self.launcher.wg_key_loaded_from_keyring = true;
                            } else {
                                self.launcher.wg_secrets = WireGuardSecrets::default();
                                self.launcher.wg_key_loaded_from_keyring = false;
                            }
                            self.launcher.wg_test_status =
                                Some((true, format!("Selected saved tunnel '{}'.", tun.name)));
                        }
                    } else {
                        self.launcher.draft.advanced.wireguard.saved_tunnel_id = None;
                    }
                    let sz = self.desired_launcher_size();
                    self.ensure_compact_size(ctx, sz);
                }
                LauncherAction::DeleteReusableWireGuardTunnel(tid) => {
                    self.store.wireguard_tunnels.retain(|t| t.id != tid);
                    CredentialStore::delete_wg_tunnel_secrets(tid);
                    for p in &mut self.store.profiles {
                        if p.advanced.wireguard.saved_tunnel_id == Some(tid) {
                            p.advanced.wireguard.saved_tunnel_id = None;
                        }
                    }
                    if self.launcher.draft.advanced.wireguard.saved_tunnel_id == Some(tid) {
                        self.launcher.draft.advanced.wireguard.saved_tunnel_id = None;
                    }
                    if !self.public_mode {
                        let _ = self.store.save_default();
                    }
                    self.launcher.wg_test_status =
                        Some((true, "Deleted saved WireGuard tunnel.".to_owned()));
                }
                LauncherAction::BrowseSshKeyFile => {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("SSH Private Key", &["pem", "key", "ppk", "*"])
                        .pick_file()
                    {
                        self.launcher.draft.advanced.ssh_jump.key_path =
                            path.to_string_lossy().into_owned();
                    }
                }
                LauncherAction::TestSshTunnel => {
                    let ssh = self.launcher.draft.advanced.ssh_jump.clone();
                    let sec = self.launcher.ssh_secrets.clone();
                    let (target_host, target_port) =
                        self.launcher.draft.general.resolved_host_port();
                    let tx = self.ssh_test_tx.clone();
                    let ctx_clone = ctx.clone();
                    self.launcher.ssh_test_status =
                        Some((true, "Testing SSH bastion connection...".to_owned()));
                    self.rt.spawn(async move {
                        let res = match probe_ssh_tunnel(
                            &ssh,
                            &sec,
                            &target_host,
                            target_port,
                            Duration::from_secs(10),
                        )
                        .await
                        {
                            Ok((ssh_rtt, Some(fwd_rtt))) => (
                                true,
                                format!(
                                    "SSH login OK ({:.0} ms) → RDP port reachable ({:.0} ms)",
                                    ssh_rtt.as_secs_f64() * 1000.0,
                                    fwd_rtt.as_secs_f64() * 1000.0
                                ),
                            ),
                            Ok((ssh_rtt, None)) => (
                                true,
                                format!("SSH login OK ({:.0} ms)", ssh_rtt.as_secs_f64() * 1000.0),
                            ),
                            Err(err) => (false, format!("{err:#}")),
                        };
                        let _ = tx.send(res);
                        ctx_clone.request_repaint();
                    });
                }
                LauncherAction::RefreshAudioDevices => {
                    let (inputs, outputs) = list_local_audio_devices();
                    self.launcher.audio_input_devices = inputs;
                    self.launcher.audio_output_devices = outputs;
                }
                LauncherAction::RefreshOnlineStatuses => {
                    self.refresh_online_statuses(ctx);
                }
                LauncherAction::WaitForReboot => {
                    let prof = self.launcher.draft.clone();
                    self.start_reboot_watch(ctx, None, prof);
                }
                LauncherAction::ToggleMicrophone => {
                    self.launcher.draft.local_resources.audio_recording =
                        !self.launcher.draft.local_resources.audio_recording;
                    let on = self.launcher.draft.local_resources.audio_recording;
                    if let Some(saved) = self
                        .store
                        .profiles
                        .iter_mut()
                        .find(|p| p.id == self.launcher.draft.id)
                    {
                        saved.local_resources.audio_recording = on;
                        if !self.public_mode {
                            let _ = self.store.save_default();
                        }
                    }
                    self.launcher.status_banner = Some((
                        true,
                        if on {
                            "Microphone Passthrough ON — Windows will have access to your local mic."
                                .to_owned()
                        } else {
                            "Microphone Passthrough OFF.".to_owned()
                        },
                    ));
                }
                LauncherAction::SendWol => {
                    match send_wake_on_lan(&self.launcher.draft.mac_address) {
                        Ok(()) => {
                            self.launcher.status_banner = Some((
                                true,
                                format!(
                                    "Sent Wake-on-LAN packet to {}.",
                                    self.launcher.draft.mac_address.trim()
                                ),
                            ));
                        }
                        Err(err) => {
                            self.launcher.status_banner =
                                Some((false, format!("Wake-on-LAN failed: {err}")));
                        }
                    }
                }
                LauncherAction::ClearSavedPassword => {
                    let id = self.launcher.draft.id;
                    CredentialStore::delete_all_for_profile(id);
                    self.launcher.password_input.clear();
                    self.launcher.gateway_password_input.clear();
                    self.launcher.wg_secrets = WireGuardSecrets::default();
                    self.launcher.wg_key_loaded_from_keyring = false;
                    self.launcher.password_loaded_from_keyring = false;
                    self.launcher.status_banner =
                        Some((true, "Removed saved credentials & keys.".to_owned()));
                }
                LauncherAction::OpenHelp => {
                    self.show_help_modal = true;
                }
                LauncherAction::OpenTrustedCerts => {
                    self.show_trusted_certs_modal = true;
                }
                LauncherAction::ToggleOptions(_) => {
                    let sz = self.desired_launcher_size();
                    self.ensure_compact_size(ctx, sz);
                }
                LauncherAction::ToggleCaptureProtection => {
                    self.toggle_capture_protection(ctx);
                }
                LauncherAction::ToggleMaskAddresses => {
                    self.toggle_mask_addresses(ctx);
                }
                LauncherAction::RequestClearAllData => {
                    self.show_clear_data_confirm = true;
                }
            }
        }
    }

    /// Renders the clean in-window 1:1 mstsc Certificate Trust step (NEVER overlaps "Connecting...").
    fn render_compact_cert_view(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(prompt) = self.active_cert_prompt.take() else {
            return;
        };
        let dark = ui.visuals().dark_mode;
        let panel_bg = if dark {
            Color32::from_rgb(28, 30, 36)
        } else {
            Color32::from_rgb(240, 240, 240)
        };
        let mut decision: Option<CertTrustDecision> = None;
        let mitm_changed = prompt.previous_fingerprint.is_some();

        egui::CentralPanel::default()
            .frame(Frame::new().fill(panel_bg).inner_margin(Margin::ZERO))
            .show(ui, |ui| {
                self.launcher.render_header_banner(ui, dark);

                Frame::new()
                    .inner_margin(Margin::symmetric(16, 12))
                    .show(ui, |ui| {
                        if mitm_changed {
                            Frame::new()
                                .fill(Color32::from_rgb(165, 35, 35))
                                .corner_radius(4.0)
                                .inner_margin(Margin::same(8))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(
                                            "WARNING: The server certificate changed since your last connection!",
                                        )
                                        .color(Color32::WHITE)
                                        .strong(),
                                    );
                                });
                            ui.add_space(8.0);
                        } else {
                            ui.label(
                                RichText::new(
                                    "The identity of the remote computer cannot be verified. Do you want to connect anyway?",
                                )
                                .strong()
                                .size(13.0),
                            );
                            ui.add_space(8.0);
                        }

                        let card_bg = if dark {
                            Color32::from_rgb(36, 39, 48)
                        } else {
                            Color32::WHITE
                        };
                        let border = if dark {
                            Color32::from_rgb(66, 72, 86)
                        } else {
                            Color32::from_rgb(206, 212, 222)
                        };
                        Frame::new()
                            .fill(card_bg)
                            .stroke(Stroke::new(1.0, border))
                            .corner_radius(4.0)
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                egui::Grid::new("compact_cert_grid")
                                    .num_columns(2)
                                    .spacing([10.0, 5.0])
                                    .min_col_width(72.0)
                                    .show(ui, |ui| {
                                        ui.label(RichText::new("Computer:").strong());
                                        let ep_display = if self.store.mask_addresses {
                                            mask_host(&prompt.info.endpoint)
                                        } else {
                                            prompt.info.endpoint.clone()
                                        };
                                        ui.monospace(ep_display);
                                        ui.end_row();

                                        ui.label(RichText::new("Subject:").strong());
                                        let subj_display = if self.store.mask_addresses {
                                            "CN=••••••".to_owned()
                                        } else {
                                            prompt.info.subject.clone()
                                        };
                                        ui.label(subj_display);
                                        ui.end_row();

                                        ui.label(RichText::new("Issuer:").strong());
                                        let iss_display = if self.store.mask_addresses {
                                            "CN=••••••".to_owned()
                                        } else {
                                            prompt.info.issuer.clone()
                                        };
                                        ui.label(iss_display);
                                        ui.end_row();

                                        ui.label(RichText::new("Valid:").strong());
                                        ui.label(
                                            RichText::new(format!(
                                                "{} → {}",
                                                prompt.info.not_before, prompt.info.not_after
                                            ))
                                            .small(),
                                        );
                                        ui.end_row();

                                        ui.label(RichText::new("SHA-256:").strong());
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&prompt.info.fingerprint_sha256)
                                                    .monospace()
                                                    .size(10.5),
                                            )
                                            .wrap(),
                                        );
                                        ui.end_row();
                                    });
                            });

                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_sized([74.0, 26.0], egui::Button::new("No"))
                                .clicked()
                                || ctx.input(|i| i.key_pressed(egui::Key::Escape))
                            {
                                decision = Some(CertTrustDecision::Reject);
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let trust_btn = egui::Button::new("Trust Always")
                                    .stroke(Stroke::new(1.5, Color32::from_rgb(0, 120, 215)))
                                    .min_size(Vec2::new(98.0, 26.0));
                                if ui.add(trust_btn).clicked() {
                                    decision = Some(CertTrustDecision::TrustAlways);
                                }
                                if ui
                                    .add_sized([90.0, 26.0], egui::Button::new("Yes (Once)"))
                                    .clicked()
                                {
                                    decision = Some(CertTrustDecision::TrustOnce);
                                }
                            });
                        });
                    });
            });

        if let Some(dec) = decision {
            let _ = prompt.responder.send(dec);
            if dec == CertTrustDecision::Reject {
                self.cancel_connecting_session(ctx);
            } else {
                self.ensure_compact_size(ctx, COMPACT_SIZE);
            }
        } else {
            self.active_cert_prompt = Some(prompt);
        }
    }

    /// Renders the clean in-window 1:1 mstsc Windows Security "Enter your credentials" view
    /// right inside the compact window (full Ctrl+C/V support, zero clipping, no giant black screen).
    fn render_compact_credential_view(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(mut cred_prompt) = self.pending_cred_prompt.take() else {
            return;
        };
        let dark = ui.visuals().dark_mode;
        let panel_bg = if dark {
            Color32::from_rgb(28, 30, 36)
        } else {
            Color32::from_rgb(240, 240, 240)
        };
        let mut submit = false;
        let mut cancel = false;

        egui::CentralPanel::default()
            .frame(Frame::new().fill(panel_bg).inner_margin(Margin::ZERO))
            .show(ui, |ui| {
                self.launcher.render_header_banner(ui, dark);

                Frame::new()
                    .inner_margin(Margin::symmetric(16, 12))
                    .show(ui, |ui| {
                        ui.label(RichText::new("Enter your credentials").strong().size(14.0));
                        let target_addr = if self.store.mask_addresses {
                            mask_host(&cred_prompt.profile.general.display_address())
                        } else {
                            cred_prompt.profile.general.display_address()
                        };
                        ui.label(
                            RichText::new(format!(
                                "These credentials will be used to connect to {target_addr}."
                            ))
                            .weak()
                            .size(12.0),
                        );

                        if let Some(err) = &cred_prompt.error_message {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(err)
                                    .color(Color32::from_rgb(230, 85, 85))
                                    .size(12.0),
                            );
                        }

                        ui.add_space(10.0);
                        let focus_username_now = !cred_prompt.initial_focus_done
                            && cred_prompt.username.trim().is_empty();
                        let focus_password_now = !cred_prompt.initial_focus_done
                            && !cred_prompt.username.trim().is_empty();
                        if !cred_prompt.initial_focus_done {
                            cred_prompt.initial_focus_done = true;
                        }

                        egui::Grid::new("compact_cred_grid")
                            .num_columns(2)
                            .spacing([12.0, 8.0])
                            .min_col_width(86.0)
                            .show(ui, |ui| {
                                ui.label("User name:");
                                let u_resp = ui.add(
                                    egui::TextEdit::singleline(&mut cred_prompt.username)
                                        .hint_text("Administrator  or  DOMAIN\\user")
                                        .desired_width(f32::INFINITY),
                                );
                                if focus_username_now {
                                    u_resp.request_focus();
                                }
                                if u_resp.lost_focus()
                                    && ctx.input(|i| i.key_pressed(egui::Key::Enter))
                                {
                                    submit = true;
                                }
                                ui.end_row();

                                ui.label("Password:");
                                ui.horizontal(|ui| {
                                    let pw_w = (ui.available_width() - 52.0).max(160.0);
                                    let pw_resp = ui.add(
                                        egui::TextEdit::singleline(&mut cred_prompt.password)
                                            .password(!cred_prompt.show_password)
                                            .hint_text("Password")
                                            .desired_width(pw_w),
                                    );
                                    if focus_password_now {
                                        pw_resp.request_focus();
                                    }
                                    if pw_resp.lost_focus()
                                        && ctx.input(|i| i.key_pressed(egui::Key::Enter))
                                    {
                                        submit = true;
                                    }
                                    let eye = if cred_prompt.show_password {
                                        "Hide"
                                    } else {
                                        "Show"
                                    };
                                    if ui.button(eye).clicked() {
                                        cred_prompt.show_password = !cred_prompt.show_password;
                                    }
                                });
                                ui.end_row();

                                if cred_prompt.needs_gateway_password {
                                    ui.label("Gateway pass:");
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut cred_prompt.gateway_password,
                                        )
                                        .password(true)
                                        .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();
                                }
                            });

                        if !self.public_mode {
                            ui.add_space(6.0);
                            ui.checkbox(&mut cred_prompt.save_to_keyring, "Remember me");
                        }

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_sized([82.0, 26.0], egui::Button::new("Cancel"))
                                .clicked()
                                || ctx.input(|i| i.key_pressed(egui::Key::Escape))
                            {
                                cancel = true;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let can_ok = !cred_prompt.username.trim().is_empty();
                                let ok_btn = egui::Button::new("OK")
                                    .stroke(if can_ok {
                                        Stroke::new(1.5, Color32::from_rgb(0, 120, 215))
                                    } else {
                                        Stroke::new(1.0, Color32::from_gray(140))
                                    })
                                    .min_size(Vec2::new(82.0, 26.0));
                                if ui.add_enabled(can_ok, ok_btn).clicked() && can_ok {
                                    submit = true;
                                }
                            });
                        });
                    });
            });

        if submit && !cred_prompt.username.trim().is_empty() {
            let mut profile = cred_prompt.profile;
            profile.general.username = cred_prompt.username.trim().to_owned();
            profile.general.domain = cred_prompt.domain.trim().to_owned();
            profile.general.save_credentials = cred_prompt.save_to_keyring;

            if !self.public_mode {
                // Auto-persist the profile FIRST so its UUID is stable across restarts and
                // matches the OS Keyring entry stored below!
                let canonical_id = self.store.record_connection(&profile);
                profile.id = canonical_id;
                if let Err(err) = self.store.save_default() {
                    warn!(%err, "Failed to save profile after credential prompt");
                }

                if cred_prompt.save_to_keyring {
                    if let Err(err) =
                        CredentialStore::set_rdp_password(profile.id, &cred_prompt.password)
                    {
                        warn!(%err, "Failed to save password to OS Keyring");
                        self.launcher.status_banner = Some((
                            false,
                            format!("Could not save password to OS Keyring: {err}"),
                        ));
                    } else if self.launcher.draft.general.resolved_host_port()
                        == profile.general.resolved_host_port()
                    {
                        self.launcher.draft.id = profile.id;
                        self.launcher.draft.general.username = profile.general.username.clone();
                        self.launcher.draft.general.domain = profile.general.domain.clone();
                        self.launcher.draft.general.save_credentials = true;
                        self.launcher.password_input = cred_prompt.password.clone();
                        self.launcher.password_loaded_from_keyring =
                            !cred_prompt.password.is_empty();
                    }
                    if !cred_prompt.gateway_password.is_empty() {
                        let _ = CredentialStore::set_gateway_password(
                            profile.id,
                            &cred_prompt.gateway_password,
                        );
                    }
                    if !cred_prompt.wireguard_secrets.private_key.is_empty()
                        && CredentialStore::set_wg_private_key(
                            profile.id,
                            &cred_prompt.wireguard_secrets.private_key,
                        )
                        .is_ok()
                    {
                        self.launcher.wg_key_loaded_from_keyring = true;
                        if !cred_prompt.wireguard_secrets.preshared_key.is_empty() {
                            let _ = CredentialStore::set_wg_preshared_key(
                                profile.id,
                                &cred_prompt.wireguard_secrets.preshared_key,
                            );
                        }
                    }
                } else {
                    CredentialStore::delete_all_for_profile(profile.id);
                    if self.launcher.draft.id == profile.id {
                        self.launcher.draft.general.username = profile.general.username.clone();
                        self.launcher.draft.general.save_credentials = false;
                        self.launcher.password_input.clear();
                        self.launcher.gateway_password_input.clear();
                        self.launcher.password_loaded_from_keyring = false;
                    }
                }
            } else if self.launcher.draft.id == profile.id {
                self.launcher.draft.general.username = profile.general.username.clone();
            }

            self.start_connecting_session(
                ctx,
                profile,
                SessionCredentials {
                    rdp_password: cred_prompt.password,
                    gateway_password: cred_prompt.gateway_password,
                    wireguard_secrets: cred_prompt.wireguard_secrets,
                    ssh_secrets: cred_prompt.ssh_secrets,
                },
            );
        } else if cancel {
            let sz = self.desired_launcher_size();
            self.ensure_compact_size(ctx, sz);
        } else {
            self.pending_cred_prompt = Some(cred_prompt);
        }
    }

    /// Renders the compact 1:1 mstsc "Connecting to <host>..." view until the handshake succeeds.
    fn render_compact_connecting_view(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(session) = &self.connecting_session else {
            return;
        };
        let title = if self.store.mask_addresses {
            "Protected Host".to_owned()
        } else {
            session.title.clone()
        };
        let (state_text, status_detail) = {
            let st = session.shared.lock().unwrap_or_else(|e| e.into_inner());
            let label = match &st.state {
                SessionState::Connecting => format!("Initiating remote connection to {title}..."),
                SessionState::Authenticating => {
                    format!("Securing & authenticating with {title}...")
                }
                _ => st.state.label(),
            };
            (label, st.telemetry.last_server_status.clone())
        };

        let dark = ui.visuals().dark_mode;
        let panel_bg = if dark {
            Color32::from_rgb(28, 30, 36)
        } else {
            Color32::from_rgb(240, 240, 240)
        };
        let mut cancel_clicked = false;

        egui::CentralPanel::default()
            .frame(Frame::new().fill(panel_bg).inner_margin(Margin::ZERO))
            .show(ui, |ui| {
                self.launcher.render_header_banner(ui, dark);

                Frame::new()
                    .inner_margin(Margin::symmetric(18, 18))
                    .show(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(6.0);
                            ui.spinner();
                            ui.add_space(10.0);
                            ui.label(RichText::new(state_text).strong().size(13.5));
                            if let Some(detail) = status_detail {
                                ui.add_space(4.0);
                                ui.label(RichText::new(detail).weak().size(11.5));
                            }
                            ui.add_space(22.0);
                            if ui
                                .add_sized([92.0, 26.0], egui::Button::new("Cancel"))
                                .clicked()
                                || ctx.input(|i| i.key_pressed(egui::Key::Escape))
                            {
                                cancel_clicked = true;
                            }
                        });
                    });
            });

        if cancel_clicked {
            self.cancel_connecting_session(ctx);
        }
    }

    /// Exits Full Screen to a properly sized normal window. When `drag_from_pos` is provided
    /// (dragging the fullscreen top connection bar downward), positions the restored window's
    /// title bar directly beneath the cursor and initiates a native OS window drag.
    fn exit_fullscreen_to_windowed(&mut self, ctx: &egui::Context, drag_from_pos: Option<Pos2>) {
        let win_size = Vec2::new(
            self.last_windowed_session_size.x.clamp(800.0, 1440.0),
            self.last_windowed_session_size.y.clamp(540.0, 900.0),
        );
        self.is_fullscreen = false;
        ctx.send_viewport_cmd(ViewportCommand::Fullscreen(false));
        ctx.send_viewport_cmd(ViewportCommand::Maximized(false));
        ctx.send_viewport_cmd(ViewportCommand::InnerSize(win_size));
        if self.store.protect_from_capture {
            self.capture_reapply_frames = 3;
        }

        if let Some(pos) = drag_from_pos {
            let outer_min = ctx
                .input(|i| i.viewport().outer_rect)
                .map_or(Pos2::ZERO, |r| r.min);
            let screen_x = outer_min.x + pos.x;
            let screen_y = outer_min.y + pos.y;
            let target_x = screen_x - win_size.x * 0.5;
            let target_y = (screen_y - 16.0).max(outer_min.y);
            ctx.send_viewport_cmd(ViewportCommand::OuterPosition(Pos2::new(
                target_x, target_y,
            )));
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
    }

    fn save_screenshot_for_session(&mut self, sid: Uuid) {
        if let Some(session) = self.sessions.iter().find(|s| s.id == sid) {
            let filename = format!(
                "rustop_{}_{}.png",
                session
                    .title
                    .replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_"),
                chrono::Local::now().format("%Y%m%d_%H%M%S")
            );
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("PNG Image", &["png"])
                .set_file_name(&filename)
                .save_file()
                && let Err(err) = session.save_screenshot(&path)
            {
                self.launcher.status_banner = Some((false, format!("Screenshot failed: {err}")));
            }
        }
    }

    /// Only shown when 1+ established remote desktop sessions exist in windowed mode.
    /// Houses session tabs on the left and quick session controls on the right so ZERO floating
    /// overlay obscures the remote desktop when windowed.
    fn render_top_tab_bar(&mut self, ui: &mut egui::Ui) {
        if self.sessions.is_empty()
            || (self.is_fullscreen && matches!(self.active_view, ActiveView::Session(_)))
        {
            return;
        }
        let ctx = ui.ctx().clone();
        let active_sid = match self.active_view {
            ActiveView::Session(sid) => Some(sid),
            ActiveView::Launcher | ActiveView::Wall => None,
        };
        let mut req_fullscreen = false;
        let mut req_copy_screenshot: Option<Uuid> = None;
        let mut req_save_screenshot: Option<Uuid> = None;
        let mut req_type_clipboard: Option<Uuid> = None;
        let mut req_toggle_recording: Option<Uuid> = None;
        let mut req_run_snippet: Option<(Uuid, String)> = None;
        let mut req_open_snippets = false;
        let mut req_toggle_mic: Option<Uuid> = None;
        let mut req_open_mic_modal = false;
        let mut req_toggle_wall = false;
        let mut req_hide_to_tray = false;
        let mut req_quick_switch = false;
        let mut req_lock_app = false;
        let mut req_toggle_shield = false;
        let mut req_toggle_mask = false;
        let mask_addresses = self.store.mask_addresses;
        let protect_from_capture = self.store.protect_from_capture;
        let lock_configured = self.store.lock.is_actively_configured();
        let tray_supported = self.tray.is_supported();
        let snippets_snapshot = self.store.snippets.clone();

        egui::Panel::top("rustop_top_bar")
            .exact_size(28.0)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    let on_launcher = self.active_view == ActiveView::Launcher;
                    if ui
                        .selectable_label(
                            on_launcher,
                            RichText::new("+ Connect").strong().size(12.0),
                        )
                        .clicked()
                    {
                        self.active_view = ActiveView::Launcher;
                    }
                    ui.separator();
                    let on_wall = self.active_view == ActiveView::Wall;
                    if ui
                        .selectable_label(on_wall, RichText::new("Wall").strong().size(12.0))
                        .on_hover_text("Live Multi-Session Thumbnail Grid (Ctrl+Alt+G)")
                        .clicked()
                    {
                        req_toggle_wall = true;
                    }

                    let mut to_close: Option<Uuid> = None;
                    let mut to_select: Option<Uuid> = None;

                    for (idx, s) in self.sessions.iter().enumerate() {
                        ui.separator();
                        let state = s
                            .shared
                            .lock()
                            .map(|st| st.state.clone())
                            .unwrap_or(SessionState::Connecting);
                        let dot_col = match state {
                            SessionState::Connected => Color32::from_rgb(55, 190, 105),
                            SessionState::Connecting
                            | SessionState::Authenticating
                            | SessionState::Reconnecting { .. } => Color32::from_rgb(230, 175, 55),
                            SessionState::Disconnected(_) | SessionState::Failed(_) => {
                                Color32::from_rgb(220, 75, 75)
                            }
                        };
                        let active = self.active_view == ActiveView::Session(s.id);
                        let tab_label = if mask_addresses {
                            format!("Protected Session {}", idx + 1)
                        } else {
                            s.title.clone()
                        };
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("●").color(dot_col).size(9.5));
                            if ui
                                .selectable_label(active, RichText::new(tab_label).size(12.0))
                                .clicked()
                            {
                                to_select = Some(s.id);
                            }
                            if ui.small_button("×").clicked() {
                                to_close = Some(s.id);
                            }
                        });
                    }

                    if let Some(sid) = active_sid
                        && let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid)
                    {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .small_button("Full Screen")
                                .on_hover_text("Enter Full Screen (Ctrl+Alt+Enter)")
                                .clicked()
                            {
                                req_fullscreen = true;
                            }
                            if ui
                                .small_button(if self.show_diagnostics {
                                    "Info ●"
                                } else {
                                    "Info"
                                })
                                .on_hover_text("Toggle live session diagnostics & logs")
                                .clicked()
                            {
                                self.show_diagnostics = !self.show_diagnostics;
                            }
                            if tray_supported
                                && ui
                                    .small_button("Tray")
                                    .on_hover_text(
                                        "Minimize Rustop to the Windows System Tray (keeps active sessions alive)",
                                    )
                                    .clicked()
                            {
                                req_hide_to_tray = true;
                            }
                            if let Some(secs) = session.recording_elapsed_secs() {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(format!(
                                                "● REC {:02}:{:02}",
                                                secs / 60,
                                                secs % 60
                                            ))
                                            .color(Color32::WHITE)
                                            .strong()
                                            .size(11.0),
                                        )
                                        .fill(Color32::from_rgb(198, 42, 42))
                                        .small(),
                                    )
                                    .on_hover_text("Stop & save clip recording (Ctrl+Alt+R)")
                                    .clicked()
                                {
                                    req_toggle_recording = Some(sid);
                                }
                            } else if ui
                                .small_button("Rec")
                                .on_hover_text("Record remote desktop clip to GIF (Ctrl+Alt+R)")
                                .clicked()
                            {
                                req_toggle_recording = Some(sid);
                            }
                            if ui
                                .small_button("Shot")
                                .on_hover_text(
                                    "Copy screenshot to clipboard (Ctrl+Alt+S) — Save PNG in Keys menu",
                                )
                                .clicked()
                            {
                                req_copy_screenshot = Some(sid);
                            }
                            if ui
                                .small_button(session.scaling_mode.label())
                                .on_hover_text("Cycle scaling (Dynamic / Fit / 1:1)")
                                .clicked()
                            {
                                session.scaling_mode = match session.scaling_mode {
                                    ScalingMode::DynamicResize => ScalingMode::FitToWindow,
                                    ScalingMode::FitToWindow => ScalingMode::NativeOneToOne,
                                    ScalingMode::NativeOneToOne => ScalingMode::DynamicResize,
                                };
                            }
                            let (mic_status, mic_connected_at, mic_state_connected) = session
                                .shared
                                .lock()
                                .map(|st| {
                                    (
                                        st.mic_status.clone(),
                                        st.connected_at,
                                        st.state == SessionState::Connected,
                                    )
                                })
                                .unwrap_or((MicChannelStatus::Disabled, None, false));
                            let (mic_btn_label, mic_btn_col, mic_btn_tip) = match &mic_status {
                                MicChannelStatus::Capturing => (
                                    "Mic: Live",
                                    Color32::from_rgb(55, 215, 125),
                                    "Microphone passthrough is actively capturing audio — click for diagnostics",
                                ),
                                MicChannelStatus::Negotiated => (
                                    "Mic: Ready",
                                    Color32::from_rgb(55, 215, 125),
                                    "Remote Windows negotiated 'Remote Audio' microphone — click for diagnostics",
                                ),
                                MicChannelStatus::NoLocalMic => (
                                    "No Mic",
                                    Color32::from_rgb(235, 95, 95),
                                    "No local microphone found on this PC — click to re-scan & check",
                                ),
                                MicChannelStatus::Error(_) => (
                                    "Mic !",
                                    Color32::from_rgb(235, 95, 95),
                                    "Microphone passthrough reported an error — click to inspect & fix",
                                ),
                                MicChannelStatus::Requested => {
                                    if mic_state_connected
                                        && mic_connected_at
                                            .is_some_and(|t| t.elapsed() >= Duration::from_secs(5))
                                    {
                                        (
                                            "Mic ?",
                                            Color32::from_rgb(245, 190, 70),
                                            "Mic requested, waiting on remote Windows — click to check or 1-click auto-enable on Windows Server",
                                        )
                                    } else {
                                        (
                                            "Mic...",
                                            Color32::from_rgb(115, 185, 245),
                                            "Requesting MS-RDPEAI microphone channel from remote Windows — click for status",
                                        )
                                    }
                                }
                                MicChannelStatus::Disabled => (
                                    "Mic",
                                    ui.visuals().text_color(),
                                    "Microphone passthrough is OFF — click to enable, check, or set up remote Windows",
                                ),
                            };
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(mic_btn_label)
                                            .size(11.5)
                                            .color(mic_btn_col),
                                    )
                                    .small(),
                                )
                                .on_hover_text(mic_btn_tip)
                                .clicked()
                            {
                                req_open_mic_modal = true;
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(if protect_from_capture {
                                            "Shield: ON"
                                        } else {
                                            "Shield"
                                        })
                                        .size(11.5)
                                        .color(if protect_from_capture {
                                            Color32::from_rgb(55, 215, 125)
                                        } else {
                                            ui.visuals().text_color()
                                        }),
                                    )
                                    .small(),
                                )
                                .on_hover_text(
                                    "Toggle Screen Capture Protection (Ctrl+Alt+P): hide/black out Rustop from screensharing & screenshots",
                                )
                                .clicked()
                            {
                                req_toggle_shield = true;
                            }
                            ui.menu_button("Keys ▾", |ui| {
                                if ui.button("Ctrl+Alt+Del").clicked() {
                                    session.send_operations(combo_ctrl_alt_del());
                                    ui.close();
                                }
                                if ui.button("Windows Key").clicked() {
                                    session.send_operations(combo_win_key());
                                    ui.close();
                                }
                                if ui.button("Alt+Tab").clicked() {
                                    session.send_operations(combo_alt_tab());
                                    ui.close();
                                }
                                if ui.button("Task Manager (Ctrl+Shift+Esc)").clicked() {
                                    session.send_operations(combo_task_manager());
                                    ui.close();
                                }
                                if ui.button("Alt+F4").clicked() {
                                    session.send_operations(combo_alt_f4());
                                    ui.close();
                                }
                                if ui.button("PrintScreen").clicked() {
                                    session.send_operations(combo_print_screen());
                                    ui.close();
                                }
                                ui.separator();
                                if ui.button("Type Clipboard (Ctrl+Alt+V)").clicked() {
                                    req_type_clipboard = Some(sid);
                                    ui.close();
                                }
                                ui.menu_button("Snippets ▸", |ui| {
                                    if snippets_snapshot.is_empty() {
                                        ui.label(RichText::new("No snippets yet").weak().small());
                                    } else {
                                        for snip in &snippets_snapshot {
                                            if ui
                                                .button(&snip.name)
                                                .on_hover_text(&snip.body)
                                                .clicked()
                                            {
                                                req_run_snippet = Some((sid, snip.body.clone()));
                                                ui.close();
                                            }
                                        }
                                    }
                                    ui.separator();
                                    if ui.button("Manage Snippets...").clicked() {
                                        req_open_snippets = true;
                                        ui.close();
                                    }
                                });
                                if ui.button("Copy Screenshot (Ctrl+Alt+S)").clicked() {
                                    req_copy_screenshot = Some(sid);
                                    ui.close();
                                }
                                if ui.button("Save Screenshot (PNG)...").clicked() {
                                    req_save_screenshot = Some(sid);
                                    ui.close();
                                }
                                if ui
                                    .button(if session.is_recording() {
                                        "Stop Recording (Ctrl+Alt+R)"
                                    } else {
                                        "Record Clip (Ctrl+Alt+R)"
                                    })
                                    .clicked()
                                {
                                    req_toggle_recording = Some(sid);
                                    ui.close();
                                }
                                if ui.button("Wall View (Ctrl+Alt+G)").clicked() {
                                    req_toggle_wall = true;
                                    ui.close();
                                }
                                if ui.button("Quick Switch (Ctrl+Alt+K)").clicked() {
                                    req_quick_switch = true;
                                    ui.close();
                                }
                                let mut mic_on = session.profile.local_resources.audio_recording;
                                if ui
                                    .checkbox(&mut mic_on, "Microphone Passthrough (reconnects)")
                                    .clicked()
                                {
                                    req_toggle_mic = Some(sid);
                                    ui.close();
                                }
                                if ui.button("Check / Setup Remote Microphone...").clicked() {
                                    req_open_mic_modal = true;
                                    ui.close();
                                }
                                if lock_configured
                                    && ui.button("Lock Rustop (Ctrl+Alt+L)").clicked()
                                {
                                    req_lock_app = true;
                                    ui.close();
                                }
                                ui.separator();
                                let mut win_shortcuts =
                                    session.profile.local_resources.keyboard_hook
                                        == crate::profile::KeyboardHookMode::OnRemoteComputer;
                                if ui
                                    .checkbox(
                                        &mut win_shortcuts,
                                        "Send Alt+Tab / Win when windowed",
                                    )
                                    .clicked()
                                {
                                    session.profile.local_resources.keyboard_hook =
                                        if win_shortcuts {
                                            crate::profile::KeyboardHookMode::OnRemoteComputer
                                        } else {
                                            crate::profile::KeyboardHookMode::OnlyWhenFullscreen
                                        };
                                    ui.close();
                                }
                                let mut m = mask_addresses;
                                if ui.checkbox(&mut m, "Mask IP / Hostname").clicked() {
                                    req_toggle_mask = true;
                                    ui.close();
                                }
                            });
                        });
                    }

                    if let Some(sid) = to_select {
                        self.active_view = ActiveView::Session(sid);
                    }
                    if let Some(sid) = to_close {
                        self.close_session(&ctx, sid);
                    }
                });
            });

        if req_fullscreen {
            if let Some(rect) = ctx.input(|i| i.viewport().inner_rect)
                && rect.width() >= 640.0
                && rect.height() >= 480.0
            {
                self.last_windowed_session_size = rect.size();
            }
            self.is_fullscreen = true;
            ctx.send_viewport_cmd(ViewportCommand::Fullscreen(true));
            if self.store.protect_from_capture {
                self.capture_reapply_frames = 3;
            }
        }
        if req_toggle_shield {
            self.toggle_capture_protection(&ctx);
        }
        if req_toggle_mask {
            self.toggle_mask_addresses(&ctx);
        }
        if let Some(sid) = req_copy_screenshot {
            self.copy_screenshot_for_session(&ctx, sid);
        }
        if let Some(sid) = req_save_screenshot {
            self.save_screenshot_for_session(sid);
        }
        if let Some(sid) = req_type_clipboard {
            self.type_clipboard_for_session(&ctx, sid);
        }
        if let Some(sid) = req_toggle_recording {
            self.toggle_recording_for_session(&ctx, sid);
        }
        if let Some((sid, body)) = req_run_snippet {
            self.run_snippet_for_session(&ctx, sid, &body);
        }
        if req_open_snippets {
            self.show_snippets_modal = true;
        }
        if let Some(sid) = req_toggle_mic {
            self.toggle_microphone_for_session(&ctx, sid);
        }
        if req_open_mic_modal {
            self.open_mic_modal();
        }
        if req_toggle_wall {
            self.toggle_wall_view(&ctx);
        }
        if req_hide_to_tray {
            self.hide_to_tray(&ctx);
        }
        if req_quick_switch {
            self.open_quick_switch();
        }
        if req_lock_app {
            self.trigger_lock(&ctx, false);
        }
    }

    fn render_utility_modals(&mut self, ctx: &egui::Context) {
        // Trusted Certificates Manager Modal
        if self.show_trusted_certs_modal {
            let mut open = true;
            egui::Window::new("Trusted Server Certificates")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .resizable(true)
                .default_width(420.0)
                .show(ctx, |ui| {
                    let mut revoke_endpoint: Option<String> = None;
                    {
                        let guard = self.trusted_certs.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.entries.is_empty() {
                            ui.label(RichText::new("No pinned server certificates yet.").weak());
                        } else {
                            egui::ScrollArea::vertical()
                                .max_height(220.0)
                                .show(ui, |ui| {
                                    for entry in guard.entries.values() {
                                        Frame::new()
                                            .stroke(Stroke::new(
                                                1.0,
                                                ui.visuals().widgets.noninteractive.bg_stroke.color,
                                            ))
                                            .corner_radius(4.0)
                                            .inner_margin(Margin::same(6))
                                            .show(ui, |ui| {
                                                ui.horizontal(|ui| {
                                                    ui.label(
                                                        RichText::new(&entry.endpoint).strong(),
                                                    );
                                                    ui.with_layout(
                                                        Layout::right_to_left(Align::Center),
                                                        |ui| {
                                                            if ui.small_button("Revoke").clicked() {
                                                                revoke_endpoint =
                                                                    Some(entry.endpoint.clone());
                                                            }
                                                        },
                                                    );
                                                });
                                                ui.monospace(
                                                    RichText::new(&entry.fingerprint_sha256)
                                                        .size(10.0),
                                                );
                                            });
                                        ui.add_space(4.0);
                                    }
                                });
                        }
                    }
                    if let Some(ep) = revoke_endpoint {
                        let mut guard =
                            self.trusted_certs.lock().unwrap_or_else(|e| e.into_inner());
                        guard.revoke(&ep);
                        let _ = guard.save_exact_if_backed();
                    }
                });
            if !open {
                self.show_trusted_certs_modal = false;
            }
        }

        // Clean Help & Preferences Modal (Theme switch + Shortcuts + Trusted Certs)
        if self.show_help_modal {
            let mut open = true;
            egui::Window::new("Rustop Help")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_width(360.0);
                    ui.label(
                        RichText::new(format!("Rustop v{}", env!("CARGO_PKG_VERSION")))
                            .strong()
                            .size(14.0),
                    );
                    ui.label("Simple, fast, cross-platform Rust Remote Desktop client.");
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);

                    ui.horizontal(|ui| {
                        ui.label("Appearance:");
                        if ui
                            .selectable_label(self.store.theme == ThemePreference::Light, "Light")
                            .clicked()
                        {
                            self.store.theme = ThemePreference::Light;
                            apply_theme(ctx, self.store.theme);
                            let _ = self.store.save_default();
                        }
                        if ui
                            .selectable_label(self.store.theme == ThemePreference::Dark, "Dark")
                            .clicked()
                        {
                            self.store.theme = ThemePreference::Dark;
                            apply_theme(ctx, self.store.theme);
                            let _ = self.store.save_default();
                        }
                    });

                    ui.add_space(6.0);
                    ui.label(RichText::new("Privacy & Screensharing").strong());
                    let mut cap_on = self.store.protect_from_capture;
                    if ui
                        .checkbox(
                            &mut cap_on,
                            "Block screen capture / screensharing (black out window)",
                        )
                        .clicked()
                    {
                        self.toggle_capture_protection(ctx);
                    }
                    let mut mask_on = self.store.mask_addresses;
                    if ui
                        .checkbox(&mut mask_on, "Mask IP addresses & usernames on screen")
                        .clicked()
                    {
                        self.toggle_mask_addresses(ctx);
                    }

                    ui.add_space(6.0);
                    ui.label(RichText::new("Shortcuts").strong());
                    ui.label("• Enter: Connect");
                    ui.label("• Ctrl+Alt+K: Quick-Switch Command Palette");
                    ui.label("• Ctrl+Alt+G: Live Multi-Session Wall View");
                    ui.label("• Ctrl+Alt+V: Paste as Keystrokes (Lock/UAC safe)");
                    ui.label("• Ctrl+Alt+S: Copy Screenshot to Clipboard");
                    ui.label("• Ctrl+Alt+R: Record / Stop Session Clip (GIF)");
                    ui.label("• Ctrl+Alt+Enter: Toggle Full Screen");
                    ui.label("• Ctrl+Alt+P: Toggle Screen Capture Protection");
                    ui.label("• Ctrl+Alt+L: Lock Rustop");

                    if self.tray.is_supported() {
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui
                                .checkbox(
                                    &mut self.store.minimize_to_tray,
                                    "Keep System Tray icon active",
                                )
                                .changed()
                                && !self.public_mode
                            {
                                let _ = self.store.save_default();
                            }
                            if ui.small_button("Hide to Tray").clicked() {
                                self.hide_to_tray(ctx);
                            }
                        });
                    }

                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("CLI: rustop /v:host[:port] /u:user /f /w:W /h:H /admin")
                            .small()
                            .weak(),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        let lock_label = if self.store.lock.is_actively_configured() {
                            "App Lock: ON..."
                        } else {
                            "App Lock..."
                        };
                        if ui.button(lock_label).clicked() {
                            self.show_lock_settings_modal = true;
                            self.lock_setup_status = None;
                        }
                        if ui.button("Encrypted Vault...").clicked() {
                            self.show_vault_modal = true;
                            self.vault_status = None;
                        }
                        if ui.button("Snippets...").clicked() {
                            self.show_snippets_modal = true;
                        }
                        if ui.button("Trusted Certs...").clicked() {
                            self.show_trusted_certs_modal = true;
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if self.store.lock.is_actively_configured()
                            && ui.button("Lock Now (Ctrl+Alt+L)").clicked()
                        {
                            self.trigger_lock(ctx, false);
                        }
                        let clear_btn = egui::Button::new(
                            RichText::new("Clear All Stored Data...")
                                .color(Color32::from_rgb(235, 95, 95)),
                        )
                        .stroke(Stroke::new(1.0, Color32::from_rgb(185, 65, 65)));
                        if ui.add(clear_btn).clicked() {
                            self.show_clear_data_confirm = true;
                        }
                    });
                });
            if !open {
                self.show_help_modal = false;
            }
        }

        // Command Snippets & Keystroke Macros Manager Modal
        if self.show_snippets_modal {
            let mut open = true;
            let mut dirty = false;
            let mut run_body: Option<String> = None;
            let active_sid = match self.active_view {
                ActiveView::Session(sid) => Some(sid),
                _ => None,
            };
            egui::Window::new("Command Snippets & Macros")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(true)
                .default_width(440.0)
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(
                            "Tokens: {ENTER}  {TAB}  {ESC}  {WAIT:500}  {WIN+R}  {CTRL+C}  {CTRL+V}  {CTRL+A}  {ALT+F4}",
                        )
                        .weak()
                        .small(),
                    );
                    ui.add_space(6.0);
                    let mut remove_id: Option<Uuid> = None;
                    egui::ScrollArea::vertical()
                        .max_height(190.0)
                        .show(ui, |ui| {
                            for snip in &self.store.snippets {
                                Frame::new()
                                    .stroke(Stroke::new(
                                        1.0,
                                        ui.visuals().widgets.noninteractive.bg_stroke.color,
                                    ))
                                    .corner_radius(4.0)
                                    .inner_margin(Margin::same(6))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(&snip.name).strong());
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if ui.small_button("Delete").clicked() {
                                                        remove_id = Some(snip.id);
                                                    }
                                                    if active_sid.is_some()
                                                        && ui.small_button("Run").clicked()
                                                    {
                                                        run_body = Some(snip.body.clone());
                                                    }
                                                },
                                            );
                                        });
                                        ui.monospace(RichText::new(&snip.body).size(11.0));
                                    });
                                ui.add_space(4.0);
                            }
                        });
                    if let Some(id) = remove_id {
                        self.store.snippets.retain(|s| s.id != id);
                        dirty = true;
                    }

                    ui.separator();
                    ui.add_space(4.0);
                    ui.label(RichText::new("Add New Snippet").strong());
                    egui::Grid::new("snippet_add_grid")
                        .num_columns(2)
                        .spacing([8.0, 5.0])
                        .min_col_width(64.0)
                        .show(ui, |ui| {
                            ui.label("Name:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.snippet_edit_name)
                                    .hint_text("e.g. Flush DNS")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();
                            ui.label("Macro:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.snippet_edit_body)
                                    .font(egui::TextStyle::Monospace)
                                    .hint_text("ipconfig /flushdns{ENTER}")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();
                            ui.label("Note:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.snippet_edit_desc)
                                    .hint_text("Optional description")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();
                        });
                    ui.add_space(6.0);
                    let can_add = !self.snippet_edit_name.trim().is_empty()
                        && !self.snippet_edit_body.trim().is_empty();
                    if ui
                        .add_enabled(can_add, egui::Button::new("+ Add Snippet"))
                        .clicked()
                    {
                        self.store.snippets.push(CommandSnippet {
                            id: Uuid::new_v4(),
                            name: self.snippet_edit_name.trim().to_owned(),
                            body: self.snippet_edit_body.clone(),
                            description: self.snippet_edit_desc.trim().to_owned(),
                        });
                        self.snippet_edit_name.clear();
                        self.snippet_edit_body.clear();
                        self.snippet_edit_desc.clear();
                        dirty = true;
                    }
                });
            if dirty && !self.public_mode {
                let _ = self.store.save_default();
            }
            if let (Some(sid), Some(body)) = (active_sid, run_body) {
                self.show_snippets_modal = false;
                self.run_snippet_for_session(ctx, sid, &body);
            } else if !open {
                self.show_snippets_modal = false;
            }
        }

        // Encrypted Vault Backup & Transfer Modal (.rustopvault — Argon2id + AES-256-GCM)
        if self.show_vault_modal {
            let mut open = true;
            let mut do_export = false;
            let mut do_import = false;
            egui::Window::new("Encrypted Vault Backup (.rustopvault)")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_width(390.0);
                    ui.label(
                        "Export or import all saved profiles, WireGuard tunnels, snippets, and keyring secrets encrypted with Argon2id + AES-256-GCM.",
                    );
                    ui.add_space(8.0);
                    egui::Grid::new("vault_pw_grid")
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .min_col_width(96.0)
                        .show(ui, |ui| {
                            ui.label("Passphrase:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.vault_passphrase)
                                    .password(true)
                                    .hint_text("Min 6 characters")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();
                            ui.label("Confirm (Export):");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.vault_confirm_pass)
                                    .password(true)
                                    .hint_text("Re-enter passphrase for export")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();
                        });
                    ui.add_space(6.0);
                    ui.checkbox(
                        &mut self.vault_include_secrets,
                        "Include / restore saved passwords, WireGuard keys & SSH keys",
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Export .rustopvault...").clicked() {
                            do_export = true;
                        }
                        if ui.button("Import .rustopvault...").clicked() {
                            do_import = true;
                        }
                    });
                    if let Some((ok, msg)) = &self.vault_status {
                        ui.add_space(8.0);
                        let col = if *ok {
                            Color32::from_rgb(65, 205, 125)
                        } else {
                            Color32::from_rgb(235, 95, 95)
                        };
                        ui.add(egui::Label::new(RichText::new(msg).color(col).small()).wrap());
                    }
                });

            if do_export {
                if self.vault_passphrase.chars().count() < 6 {
                    self.vault_status = Some((
                        false,
                        "Vault passphrase must be at least 6 characters.".to_owned(),
                    ));
                } else if self.vault_passphrase != self.vault_confirm_pass {
                    self.vault_status =
                        Some((false, "Passphrase confirmation does not match.".to_owned()));
                } else if let Some(path) = rfd::FileDialog::new()
                    .add_filter("Rustop Encrypted Vault", &["rustopvault"])
                    .set_file_name(format!(
                        "rustop_backup_{}.rustopvault",
                        chrono::Local::now().format("%Y%m%d")
                    ))
                    .save_file()
                {
                    match export_vault_file(
                        &self.store,
                        &path,
                        &self.vault_passphrase,
                        self.vault_include_secrets,
                    ) {
                        Ok(payload) => {
                            self.vault_passphrase.clear();
                            self.vault_confirm_pass.clear();
                            self.vault_status = Some((
                                true,
                                format!(
                                    "Encrypted vault exported ({} profiles, {} WireGuard tunnels, {} snippets).",
                                    payload.profiles.len(),
                                    payload.wireguard_tunnels.len(),
                                    payload.snippets.len()
                                ),
                            ));
                        }
                        Err(err) => {
                            self.vault_status = Some((false, format!("Export failed: {err:#}")));
                        }
                    }
                }
            } else if do_import {
                if self.vault_passphrase.is_empty() {
                    self.vault_status = Some((
                        false,
                        "Enter the vault's passphrase above before clicking Import.".to_owned(),
                    ));
                } else if let Some(path) = rfd::FileDialog::new()
                    .add_filter("Rustop Encrypted Vault", &["rustopvault"])
                    .pick_file()
                {
                    match import_vault_file(
                        &mut self.store,
                        &path,
                        &self.vault_passphrase,
                        self.vault_include_secrets && !self.public_mode,
                    ) {
                        Ok(sum) => {
                            self.vault_passphrase.clear();
                            self.vault_confirm_pass.clear();
                            if !self.public_mode {
                                let _ = self.store.save_default();
                                sync_jump_list(&self.store);
                            }
                            self.sync_tray_menu();
                            load_keyring_passwords_into_launcher(&mut self.launcher);
                            self.vault_status = Some((
                                true,
                                format!(
                                    "Imported {} profile(s), {} tunnel(s), {} snippet(s), and {} keyring secret(s).",
                                    sum.profiles_merged,
                                    sum.tunnels_merged,
                                    sum.snippets_merged,
                                    sum.secrets_restored
                                ),
                            ));
                        }
                        Err(err) => {
                            self.vault_status = Some((false, format!("Import failed: {err:#}")));
                        }
                    }
                }
            }

            if !open {
                self.show_vault_modal = false;
                self.vault_passphrase.clear();
                self.vault_confirm_pass.clear();
            }
        }

        // App Lock & Idle Auto-Lock Configuration Modal
        if self.show_lock_settings_modal {
            let mut open = true;
            let mut done_clicked = false;
            let mut dirty = false;
            let mut lock_now_clicked = false;
            egui::Window::new("App Lock & Security")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_width(370.0);
                    ui.label(
                        "Protect saved RDP profiles and live sessions with Windows Hello and/or a Master PIN.",
                    );
                    ui.add_space(8.0);

                    if ui
                        .checkbox(
                            &mut self.store.lock.enabled,
                            "Require unlock on startup & manual lock (Ctrl+Alt+L)",
                        )
                        .changed()
                    {
                        dirty = true;
                    }

                    if cfg!(windows) {
                        let hello_label = if self.hello_available {
                            "Unlock with Windows Hello (Face / Fingerprint / Windows PIN)"
                        } else {
                            "Unlock with Windows Hello (not configured on this PC)"
                        };
                        ui.add_enabled_ui(self.hello_available, |ui| {
                            if ui
                                .checkbox(&mut self.store.lock.use_windows_hello, hello_label)
                                .changed()
                            {
                                dirty = true;
                            }
                        });
                    }

                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(6.0);

                    let pin_heading = if self.store.lock.has_master_pin() {
                        "Master PIN / Passphrase (Configured)"
                    } else {
                        "Master PIN / Passphrase (Not set)"
                    };
                    ui.label(RichText::new(pin_heading).strong());
                    ui.add_space(4.0);
                    egui::Grid::new("lock_pin_setup_grid")
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .min_col_width(96.0)
                        .show(ui, |ui| {
                            ui.label("New PIN:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.lock_new_pin)
                                    .password(true)
                                    .hint_text("At least 4 characters")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();

                            ui.label("Confirm PIN:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.lock_confirm_pin)
                                    .password(true)
                                    .hint_text("Re-enter PIN")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();
                        });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Set / Update PIN").clicked() {
                            if self.lock_new_pin.chars().count() < 4 {
                                self.lock_setup_status = Some((
                                    false,
                                    "Master PIN must be at least 4 characters.".to_owned(),
                                ));
                            } else if self.lock_new_pin != self.lock_confirm_pin {
                                self.lock_setup_status =
                                    Some((false, "PIN entries do not match.".to_owned()));
                            } else {
                                self.store.lock.set_master_pin(&self.lock_new_pin);
                                self.store.lock.enabled = true;
                                self.lock_new_pin.clear();
                                self.lock_confirm_pin.clear();
                                dirty = true;
                                self.lock_setup_status = Some((
                                    true,
                                    "Master PIN saved (salted SHA-256) and App Lock enabled."
                                        .to_owned(),
                                ));
                            }
                        }
                        if self.store.lock.has_master_pin()
                            && ui.button("Remove PIN").clicked()
                        {
                            self.store.lock.clear_master_pin();
                            if !self.store.lock.is_actively_configured() {
                                self.store.lock.enabled = false;
                            }
                            dirty = true;
                            self.lock_setup_status =
                                Some((true, "Removed Master PIN.".to_owned()));
                        }
                    });

                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);

                    ui.label(RichText::new("Idle Auto-Lock").strong());
                    ui.horizontal(|ui| {
                        ui.label("Lock after inactivity:");
                        let cur_label = match self.store.lock.idle_lock_minutes {
                            0 => "Off".to_owned(),
                            m => format!("{m} minutes"),
                        };
                        egui::ComboBox::from_id_salt("idle_lock_minutes_combo")
                            .selected_text(cur_label)
                            .width(120.0)
                            .show_ui(ui, |ui| {
                                for mins in [0u32, 5, 10, 15, 30, 60] {
                                    let label = if mins == 0 {
                                        "Off".to_owned()
                                    } else {
                                        format!("{mins} minutes")
                                    };
                                    if ui
                                        .selectable_value(
                                            &mut self.store.lock.idle_lock_minutes,
                                            mins,
                                            label,
                                        )
                                        .changed()
                                    {
                                        dirty = true;
                                    }
                                }
                            });
                    });
                    if ui
                        .checkbox(
                            &mut self.store.lock.disconnect_on_idle_lock,
                            "Disconnect active RDP sessions on idle lock",
                        )
                        .changed()
                    {
                        dirty = true;
                    }

                    if self.store.lock.enabled && !self.store.lock.is_actively_configured() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "Set a Master PIN or enable Windows Hello to activate App Lock.",
                            )
                            .color(Color32::from_rgb(235, 175, 65))
                            .small(),
                        );
                    }

                    if let Some((ok, msg)) = &self.lock_setup_status {
                        ui.add_space(6.0);
                        let col = if *ok {
                            Color32::from_rgb(65, 200, 120)
                        } else {
                            Color32::from_rgb(235, 95, 95)
                        };
                        ui.label(RichText::new(msg).color(col).small());
                    }

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if self.store.lock.is_actively_configured()
                            && ui.button("Test Lock Now").clicked()
                        {
                            lock_now_clicked = true;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Done").clicked() {
                                done_clicked = true;
                            }
                        });
                    });
                });

            if dirty && !self.public_mode {
                let _ = self.store.save_default();
            }
            if lock_now_clicked {
                self.show_lock_settings_modal = false;
                self.trigger_lock(ctx, false);
            } else if !open || done_clicked {
                self.show_lock_settings_modal = false;
                self.lock_new_pin.clear();
                self.lock_confirm_pin.clear();
            }
        }

        // Live Microphone Passthrough Check & 1-Click Remote Windows Setup Modal
        if self.show_mic_modal {
            let mut open = true;
            let mut do_auto_fix: Option<Uuid> = None;
            let mut do_open_sound: Option<Uuid> = None;
            let mut do_copy_ps = false;
            let mut do_rescan = false;
            let mut do_reconnect_with_mic: Option<Uuid> = None;

            let active_sid = match self.active_view {
                ActiveView::Session(sid) => Some(sid),
                _ => None,
            };
            let session_info = active_sid.and_then(|sid| {
                self.sessions.iter().find(|s| s.id == sid).map(|s| {
                    let st = s.shared.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        sid,
                        st.state == SessionState::Connected,
                        s.profile.local_resources.audio_recording,
                        st.mic_status.clone(),
                        st.local_mic_name.clone(),
                        st.connected_at,
                    )
                })
            });

            egui::Window::new("Microphone Passthrough Check & Setup")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_width(430.0);

                    let (sid_opt, is_connected, mic_enabled, mic_status, local_mic, connected_at) =
                        match session_info {
                            Some((sid, conn, en, st, loc, at)) => {
                                (Some(sid), conn, en, st, loc, at)
                            }
                            None => (
                                None,
                                false,
                                self.launcher.draft.local_resources.audio_recording,
                                MicChannelStatus::Disabled,
                                self.launcher.audio_input_devices.first().cloned(),
                                None,
                            ),
                        };

                    let green = Color32::from_rgb(65, 205, 125);
                    let amber = Color32::from_rgb(240, 185, 65);
                    let red = Color32::from_rgb(235, 95, 95);
                    let blue = Color32::from_rgb(105, 180, 245);

                    Frame::new()
                        .stroke(Stroke::new(
                            1.0,
                            ui.visuals().widgets.noninteractive.bg_stroke.color,
                        ))
                        .corner_radius(6.0)
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::Grid::new("mic_diag_grid")
                                .num_columns(2)
                                .spacing([12.0, 7.0])
                                .min_col_width(135.0)
                                .show(ui, |ui| {
                                    ui.label(RichText::new("1. Local Microphone:").strong());
                                    if let Some(name) = &local_mic {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("✓ {name}")).color(green),
                                            )
                                            .wrap(),
                                        );
                                    } else if let Some(first) =
                                        self.launcher.audio_input_devices.first()
                                    {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("✓ {first}")).color(green),
                                            )
                                            .wrap(),
                                        );
                                    } else {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("✗ No local microphone detected")
                                                    .color(red),
                                            )
                                            .wrap(),
                                        );
                                    }
                                    ui.end_row();

                                    ui.label(RichText::new("2. RDP Handshake:").strong());
                                    if mic_enabled {
                                        ui.label(
                                            RichText::new("✓ Requested (MS-RDPEAI Remote Audio)")
                                                .color(green),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new("○ Disabled for this session").weak(),
                                        );
                                    }
                                    ui.end_row();

                                    ui.label(RichText::new("3. Remote Windows:").strong());
                                    match &mic_status {
                                        MicChannelStatus::Capturing => {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(
                                                        "✓ Live — remote Windows is actively capturing your mic!",
                                                    )
                                                    .color(green),
                                                )
                                                .wrap(),
                                            );
                                        }
                                        MicChannelStatus::Negotiated => {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(
                                                        "✓ Ready — 'Remote Audio' microphone negotiated!",
                                                    )
                                                    .color(green),
                                                )
                                                .wrap(),
                                            );
                                        }
                                        MicChannelStatus::Requested => {
                                            if is_connected
                                                && connected_at.is_some_and(|t| {
                                                    t.elapsed() >= Duration::from_secs(5)
                                                })
                                            {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(
                                                            "⚠ Not opened yet — Windows Server blocks mic redirection by default (fDisableAudioCapture = 1).",
                                                        )
                                                        .color(amber),
                                                    )
                                                    .wrap(),
                                                );
                                            } else {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(
                                                            "⏳ Waiting for remote Windows AUDIO_INPUT handshake...",
                                                        )
                                                        .color(blue),
                                                    )
                                                    .wrap(),
                                                );
                                            }
                                        }
                                        MicChannelStatus::NoLocalMic => {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(
                                                        "✗ Connect or enable a microphone on your local PC first.",
                                                    )
                                                    .color(red),
                                                )
                                                .wrap(),
                                            );
                                        }
                                        MicChannelStatus::Error(err) => {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!("✗ {err}")).color(red),
                                                )
                                                .wrap(),
                                            );
                                        }
                                        MicChannelStatus::Disabled => {
                                            ui.label(
                                                RichText::new(
                                                    "○ Off — click Reconnect with Mic below.",
                                                )
                                                .weak(),
                                            );
                                        }
                                    }
                                    ui.end_row();
                                });
                        });

                    ui.add_space(8.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Windows Server 2019/2022/2025 disables RDP microphone redirection by default. Click 'Auto-Enable on Remote Windows (Admin)' to set fDisableAudioCapture = 0, start Windows Audio services, and refresh Group Policy (approve UAC if prompted), then click 'Reconnect with Mic'.",
                            )
                            .weak()
                            .small(),
                        )
                        .wrap(),
                    );

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let fix_btn = egui::Button::new(
                            RichText::new("Auto-Enable on Remote Windows (Admin)")
                                .color(Color32::WHITE)
                                .strong(),
                        )
                        .fill(Color32::from_rgb(0, 114, 206));
                        if ui
                            .add_enabled(is_connected && sid_opt.is_some(), fix_btn)
                            .on_hover_text(
                                "Opens elevated PowerShell on the remote PC, sets fDisableAudioCapture = 0, starts Audiosrv, and runs gpupdate /force",
                            )
                            .clicked()
                        {
                            do_auto_fix = sid_opt;
                        }

                        if ui
                            .add_enabled(
                                sid_opt.is_some(),
                                egui::Button::new("Reconnect with Mic"),
                            )
                            .on_hover_text(
                                "Enables Microphone Passthrough on this profile and reconnects immediately",
                            )
                            .clicked()
                        {
                            do_reconnect_with_mic = sid_opt;
                        }
                    });

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(
                                is_connected && sid_opt.is_some(),
                                egui::Button::new("Open Remote Sound Settings"),
                            )
                            .on_hover_text("Opens System → Sound on the remote Windows desktop")
                            .clicked()
                        {
                            do_open_sound = sid_opt;
                        }
                        if ui
                            .button("Copy PowerShell Fix")
                            .on_hover_text("Copy the Admin PowerShell command to your clipboard")
                            .clicked()
                        {
                            do_copy_ps = true;
                        }
                        if ui
                            .button("↻ Re-scan Local Mics")
                            .on_hover_text("Re-detect microphones plugged into this computer")
                            .clicked()
                        {
                            do_rescan = true;
                        }
                    });
                });

            if let Some(sid) = do_auto_fix {
                self.show_mic_modal = false;
                let macro_body = remote_mic_fix_macro();
                self.run_snippet_for_session(ctx, sid, &macro_body);
                self.show_toast(
                    ctx,
                    true,
                    "Running Admin mic setup on remote Windows — approve UAC if prompted, then click Reconnect with Mic.",
                );
            } else if let Some(sid) = do_open_sound {
                self.show_mic_modal = false;
                self.run_snippet_for_session(ctx, sid, REMOTE_OPEN_SOUND_SETTINGS_MACRO);
            } else if let Some(sid) = do_reconnect_with_mic {
                self.show_mic_modal = false;
                if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
                    session.profile.local_resources.audio_recording = true;
                    let pid = session.profile.id;
                    if let Some(saved) = self.store.profiles.iter_mut().find(|p| p.id == pid) {
                        saved.local_resources.audio_recording = true;
                    }
                    if self.launcher.draft.id == pid {
                        self.launcher.draft.local_resources.audio_recording = true;
                    }
                    if !self.public_mode {
                        let _ = self.store.save_default();
                    }
                }
                self.reconnect_session_in_place(ctx, sid, 0, true);
                self.show_toast(ctx, true, "Reconnecting with Microphone Passthrough ON...");
            } else if do_copy_ps {
                match arboard::Clipboard::new()
                    .and_then(|mut cb| cb.set_text(REMOTE_MIC_FIX_POWERSHELL.to_owned()))
                {
                    Ok(()) => {
                        self.show_toast(ctx, true, "Copied Admin PowerShell mic fix to clipboard.")
                    }
                    Err(err) => self.show_toast(ctx, false, format!("Clipboard error: {err}")),
                }
            } else if do_rescan {
                let (ins, outs) = list_local_audio_devices();
                let count = ins.len();
                let first_mic = ins.first().cloned();
                self.launcher.audio_input_devices = ins;
                self.launcher.audio_output_devices = outs;
                if let Some(sid) = active_sid
                    && let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid)
                    && let Ok(mut st) = session.shared.lock()
                {
                    st.local_mic_name = first_mic;
                }
                self.show_toast(
                    ctx,
                    count > 0,
                    if count > 0 {
                        format!("Detected {count} local microphone(s).")
                    } else {
                        "No local microphones detected — check your Windows audio input settings."
                            .to_owned()
                    },
                );
            }

            if !open {
                self.show_mic_modal = false;
            }
        }

        // Confirmation Warning Modal for "Clear All Stored Data"
        if self.show_clear_data_confirm {
            let mut open = true;
            let mut confirmed = false;
            let mut cancelled = false;
            let profile_count = self.store.profiles.len();
            let recent_count = self.store.recent_computers.len();
            let cert_count = self
                .trusted_certs
                .lock()
                .map(|g| g.entries.len())
                .unwrap_or(0);

            egui::Window::new("Clear All Stored Data?")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_width(370.0);
                    Frame::new()
                        .fill(Color32::from_rgb(155, 34, 34))
                        .corner_radius(4.0)
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(
                                    "Warning: This will permanently erase all saved RDP data.",
                                )
                                .color(Color32::WHITE)
                                .strong(),
                            );
                        });

                    ui.add_space(10.0);
                    ui.label("The following stored data will be removed:");
                    ui.add_space(4.0);
                    ui.label(format!("• {profile_count} saved RDP profile(s)"));
                    ui.label(format!("• {recent_count} recent computer address(es)"));
                    ui.label("• All saved RDP & Gateway passwords in your OS Keyring");
                    ui.label(format!("• {cert_count} trusted server certificate(s)"));
                    ui.label("• Cached remote desktop bitmap tiles");
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("This action cannot be undone.")
                            .color(Color32::from_rgb(235, 110, 110))
                            .strong(),
                    );

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized([88.0, 26.0], egui::Button::new("Cancel"))
                            .clicked()
                            || ctx.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            cancelled = true;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let confirm_btn = egui::Button::new(
                                RichText::new("Yes, Clear Everything")
                                    .color(Color32::WHITE)
                                    .strong(),
                            )
                            .fill(Color32::from_rgb(192, 46, 46))
                            .min_size(Vec2::new(152.0, 26.0));
                            if ui.add(confirm_btn).clicked() {
                                confirmed = true;
                            }
                        });
                    });
                });

            if confirmed {
                self.show_clear_data_confirm = false;
                self.clear_all_stored_data(ctx);
            } else if cancelled || !open {
                self.show_clear_data_confirm = false;
            }
        }
    }

    /// Full-window Application Lock screen blanking out both Launcher and live RDP sessions
    /// until unlocked via Windows Hello or the salted Master PIN/Passphrase.
    fn render_lock_screen(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.kbd_hook.set_mode(HookCaptureMode::Off);
        let _ = self.kbd_hook.drain_events();

        // Auto-prompt Windows Hello once on entering lock screen if configured & available
        if self.store.lock.use_windows_hello
            && self.hello_available
            && !self.hello_auto_triggered
            && !self.hello_pending
        {
            self.hello_auto_triggered = true;
            self.trigger_windows_hello(ctx);
        }

        let dark = ui.visuals().dark_mode;
        let bg = if dark {
            Color32::from_rgb(16, 19, 25)
        } else {
            Color32::from_rgb(234, 238, 244)
        };
        let card_bg = if dark {
            Color32::from_rgb(26, 30, 39)
        } else {
            Color32::WHITE
        };
        let card_border = if dark {
            Color32::from_rgb(60, 70, 88)
        } else {
            Color32::from_rgb(198, 206, 218)
        };

        let mut unlock_succeeded = false;
        let mut trigger_hello = false;
        let cooldown_secs = self
            .lock_cooldown_until
            .and_then(|until| until.checked_duration_since(Instant::now()))
            .map(|d| d.as_secs().saturating_add(1));
        if cooldown_secs.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        egui::CentralPanel::default()
            .frame(Frame::new().fill(bg).inner_margin(Margin::ZERO))
            .show(ui, |ui| {
                let avail = ui.available_size();
                let card_w = 340.0_f32.min((avail.x - 24.0).max(240.0));
                let top_pad = ((avail.y - 245.0) * 0.42).max(18.0);
                ui.add_space(top_pad);
                ui.vertical_centered(|ui| {
                    Frame::new()
                        .fill(card_bg)
                        .stroke(Stroke::new(1.0, card_border))
                        .corner_radius(10.0)
                        .inner_margin(Margin::same(22))
                        .show(ui, |ui| {
                            ui.set_width(card_w);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("Rustop is Locked").strong().size(17.0));
                                ui.add_space(4.0);
                                let sub = if self.sessions.is_empty() {
                                    "Verify your identity to access saved connections."
                                } else {
                                    "Active remote sessions are hidden until you unlock."
                                };
                                ui.label(RichText::new(sub).weak().size(12.0));
                                ui.add_space(14.0);

                                if self.store.lock.use_windows_hello && self.hello_available {
                                    let btn_text = if self.hello_pending {
                                        "Waiting for Windows Hello..."
                                    } else {
                                        "Unlock with Windows Hello"
                                    };
                                    let hello_btn = egui::Button::new(
                                        RichText::new(btn_text).strong().color(Color32::WHITE),
                                    )
                                    .fill(Color32::from_rgb(0, 114, 206))
                                    .min_size(Vec2::new(card_w - 20.0, 30.0));
                                    if ui.add_enabled(!self.hello_pending, hello_btn).clicked() {
                                        trigger_hello = true;
                                    }
                                    if self.store.lock.has_master_pin() {
                                        ui.add_space(10.0);
                                        ui.label(
                                            RichText::new("or enter Master PIN").weak().small(),
                                        );
                                        ui.add_space(6.0);
                                    }
                                }

                                if self.store.lock.has_master_pin() {
                                    let mut try_pin = false;
                                    let pin_resp = ui.add_enabled(
                                        cooldown_secs.is_none(),
                                        egui::TextEdit::singleline(&mut self.lock_pin_input)
                                            .password(true)
                                            .hint_text("Master PIN / Passphrase")
                                            .desired_width(card_w - 20.0),
                                    );
                                    if self.lock_focus_needed {
                                        self.lock_focus_needed = false;
                                        pin_resp.request_focus();
                                    }
                                    if pin_resp.lost_focus()
                                        && ctx.input(|i| i.key_pressed(egui::Key::Enter))
                                        && cooldown_secs.is_none()
                                    {
                                        try_pin = true;
                                    }
                                    ui.add_space(8.0);
                                    let can_submit =
                                        cooldown_secs.is_none() && !self.lock_pin_input.is_empty();
                                    if ui
                                        .add_enabled(
                                            can_submit,
                                            egui::Button::new("Unlock")
                                                .min_size(Vec2::new(110.0, 26.0)),
                                        )
                                        .clicked()
                                    {
                                        try_pin = true;
                                    }

                                    if try_pin {
                                        if self.store.lock.verify_master_pin(&self.lock_pin_input) {
                                            unlock_succeeded = true;
                                        } else {
                                            self.lock_pin_input.clear();
                                            self.lock_failed_attempts =
                                                self.lock_failed_attempts.saturating_add(1);
                                            if self.lock_failed_attempts >= 5 {
                                                self.lock_cooldown_until =
                                                    Some(Instant::now() + Duration::from_secs(3));
                                                self.lock_failed_attempts = 0;
                                                self.lock_error = Some(
                                                    "Too many wrong PIN attempts — wait 3 seconds."
                                                        .to_owned(),
                                                );
                                            } else {
                                                self.lock_error =
                                                    Some("Incorrect PIN. Try again.".to_owned());
                                                self.lock_focus_needed = true;
                                            }
                                        }
                                    }
                                }

                                if let Some(secs) = cooldown_secs {
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(format!("Please wait {secs}s..."))
                                            .color(Color32::from_rgb(235, 165, 65))
                                            .small(),
                                    );
                                } else if let Some(err) = &self.lock_error {
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(err)
                                            .color(Color32::from_rgb(235, 95, 95))
                                            .small(),
                                    );
                                }
                            });
                        });
                });
            });

        if trigger_hello {
            self.trigger_windows_hello(ctx);
        }
        if unlock_succeeded {
            self.app_locked = false;
            self.lock_pin_input.clear();
            self.lock_error = None;
            self.lock_failed_attempts = 0;
            self.lock_cooldown_until = None;
            self.last_activity = Instant::now();
            self.sync_window_title(ctx);
        }
    }

    /// Spotlight-style Quick-Switch Command Palette (`Ctrl+Alt+K`) working across
    /// Launcher, Windowed sessions, and Fullscreen sessions.
    fn render_quick_switch_palette(&mut self, ctx: &egui::Context) {
        if !self.show_quick_switch {
            return;
        }

        #[derive(Clone)]
        enum QuickCmd {
            SwitchTab(Uuid),
            ConnectProfile(Box<ConnectionProfile>),
            ConnectRecentHost(String),
            NewConnection,
            ToggleWallView,
            ToggleFullscreen,
            CopyScreenshot(Uuid),
            SaveScreenshot(Uuid),
            ToggleRecording(Uuid),
            TypeClipboard(Uuid),
            RunSnippet(Uuid, String),
            ToggleMicrophone(Uuid),
            OpenMicModal,
            OpenSnippetsManager,
            OpenVaultModal,
            HideToTray,
            ToggleCaptureShield,
            ToggleMaskIp,
            LockApp,
            OpenLockSettings,
        }

        struct QuickEntry {
            badge: &'static str,
            title: String,
            subtitle: String,
            search_haystack: String,
            cmd: QuickCmd,
        }

        let mask = self.store.mask_addresses;
        let active_sid = match self.active_view {
            ActiveView::Session(sid) => Some(sid),
            ActiveView::Launcher | ActiveView::Wall => None,
        };
        let mut entries: Vec<QuickEntry> = Vec::new();

        // 1. Open active session tabs
        for (idx, s) in self.sessions.iter().enumerate() {
            let state_lbl = s
                .shared
                .lock()
                .map(|st| st.state.label())
                .unwrap_or_else(|_| "Active".to_owned());
            let title = if mask {
                format!("Protected Session {}", idx + 1)
            } else {
                s.title.clone()
            };
            let hay = format!("tab active session {} {} {}", title, s.title, state_lbl)
                .to_ascii_lowercase();
            entries.push(QuickEntry {
                badge: "TAB",
                title,
                subtitle: state_lbl,
                search_haystack: hay,
                cmd: QuickCmd::SwitchTab(s.id),
            });
        }

        // 2. Saved profiles (favorites first)
        let mut sorted_profiles = self.store.profiles.clone();
        sorted_profiles.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| b.last_connected.cmp(&a.last_connected))
                .then_with(|| a.display_title().cmp(&b.display_title()))
        });
        for prof in sorted_profiles {
            let raw_title = prof.display_title();
            let raw_addr = prof.general.display_address();
            let title = if mask {
                mask_host(&raw_title)
            } else {
                raw_title.clone()
            };
            let mut sub_parts = Vec::new();
            if !prof.general.username.trim().is_empty() {
                sub_parts.push(if mask {
                    "••••".to_owned()
                } else {
                    prof.general.username.trim().to_owned()
                });
            }
            if !mask && raw_addr != raw_title {
                sub_parts.push(raw_addr.clone());
            }
            if prof.advanced.wireguard.is_active() {
                sub_parts.push("WireGuard".to_owned());
            } else if prof.advanced.ssh_jump.is_active() {
                sub_parts.push("SSH Jump".to_owned());
            }
            if let Some(st) = self.launcher.online_statuses.get(&prof.id) {
                match st {
                    OnlineStatus::Online(ms) => sub_parts.push(format!("● {ms}ms")),
                    OnlineStatus::Offline => sub_parts.push("● offline".to_owned()),
                    OnlineStatus::Checking => {}
                }
            }
            let hay = format!(
                "profile connect {} {} {} {}",
                raw_title,
                raw_addr,
                prof.general.username,
                if prof.advanced.wireguard.is_active() {
                    "wireguard wg"
                } else {
                    ""
                }
            )
            .to_ascii_lowercase();
            entries.push(QuickEntry {
                badge: if prof.favorite { "★" } else { "RDP" },
                title,
                subtitle: sub_parts.join(" • "),
                search_haystack: hay,
                cmd: QuickCmd::ConnectProfile(Box::new(prof)),
            });
        }

        // 3. Recent computers not already in saved profiles
        for host in &self.store.recent_computers {
            let already = self.store.profiles.iter().any(|p| {
                p.general.computer.eq_ignore_ascii_case(host)
                    || p.general.display_address().eq_ignore_ascii_case(host)
            });
            if !already {
                let title = if mask { mask_host(host) } else { host.clone() };
                entries.push(QuickEntry {
                    badge: "RECENT",
                    title,
                    subtitle: "Connect recent host".to_owned(),
                    search_haystack: format!("recent host {host}").to_ascii_lowercase(),
                    cmd: QuickCmd::ConnectRecentHost(host.clone()),
                });
            }
        }

        // 4. Quick commands & Snippets
        if let Some(sid) = active_sid {
            for snip in &self.store.snippets {
                entries.push(QuickEntry {
                    badge: "SNIP",
                    title: snip.name.clone(),
                    subtitle: snip.body.clone(),
                    search_haystack: format!(
                        "snippet macro run {} {} {}",
                        snip.name, snip.body, snip.description
                    )
                    .to_ascii_lowercase(),
                    cmd: QuickCmd::RunSnippet(sid, snip.body.clone()),
                });
            }
            entries.push(QuickEntry {
                badge: "ACTION",
                title: "Type Clipboard as Keystrokes".to_owned(),
                subtitle: "Ctrl+Alt+V — works on lock screens & UAC".to_owned(),
                search_haystack: "type paste clipboard keystrokes password lock uac".to_owned(),
                cmd: QuickCmd::TypeClipboard(sid),
            });
            entries.push(QuickEntry {
                badge: "ACTION",
                title: "Copy Screenshot to Clipboard".to_owned(),
                subtitle: "Ctrl+Alt+S — instant framebuffer copy".to_owned(),
                search_haystack: "copy screenshot clipboard snap capture image".to_owned(),
                cmd: QuickCmd::CopyScreenshot(sid),
            });
            entries.push(QuickEntry {
                badge: "ACTION",
                title: "Save Screenshot (PNG)...".to_owned(),
                subtitle: "Save live remote desktop to disk".to_owned(),
                search_haystack: "save screenshot png file image".to_owned(),
                cmd: QuickCmd::SaveScreenshot(sid),
            });
            let rec_active = self
                .sessions
                .iter()
                .find(|s| s.id == sid)
                .is_some_and(ActiveSession::is_recording);
            entries.push(QuickEntry {
                badge: "REC",
                title: if rec_active {
                    "Stop & Save Session Recording".to_owned()
                } else {
                    "Record Session Clip (GIF)".to_owned()
                },
                subtitle: "Ctrl+Alt+R — pure-Rust clip recorder".to_owned(),
                search_haystack: "record clip video gif capture rec".to_owned(),
                cmd: QuickCmd::ToggleRecording(sid),
            });
            let mic_on = self
                .sessions
                .iter()
                .find(|s| s.id == sid)
                .is_some_and(|s| s.profile.local_resources.audio_recording);
            entries.push(QuickEntry {
                badge: "AUDIO",
                title: if mic_on {
                    "Disable Microphone Passthrough (Reconnect)".to_owned()
                } else {
                    "Enable Microphone Passthrough (Reconnect)".to_owned()
                },
                subtitle: "MS-RDPEAI local mic into remote Windows".to_owned(),
                search_haystack: "microphone mic audio voice passthrough record".to_owned(),
                cmd: QuickCmd::ToggleMicrophone(sid),
            });
            entries.push(QuickEntry {
                badge: "AUDIO",
                title: "Check / Setup Remote Microphone...".to_owned(),
                subtitle: "Verify local & remote AUDIO_INPUT channel or auto-enable on Windows Server".to_owned(),
                search_haystack: "microphone mic check setup fix audio input recording windows server diagnostics".to_owned(),
                cmd: QuickCmd::OpenMicModal,
            });
            entries.push(QuickEntry {
                badge: "ACTION",
                title: if self.is_fullscreen {
                    "Exit Full Screen".to_owned()
                } else {
                    "Enter Full Screen".to_owned()
                },
                subtitle: "Ctrl+Alt+Enter".to_owned(),
                search_haystack: "fullscreen full screen window restore maximize".to_owned(),
                cmd: QuickCmd::ToggleFullscreen,
            });
        }
        if !self.sessions.is_empty() {
            entries.push(QuickEntry {
                badge: "VIEW",
                title: "Live Multi-Session Wall View".to_owned(),
                subtitle: "Ctrl+Alt+G — watch all open desktops side-by-side".to_owned(),
                search_haystack: "wall view grid dashboard thumbnails multi monitor".to_owned(),
                cmd: QuickCmd::ToggleWallView,
            });
        }
        entries.push(QuickEntry {
            badge: "ACTION",
            title: "New Connection (Launcher)".to_owned(),
            subtitle: "Open main connection dialog".to_owned(),
            search_haystack: "new connection launcher connect home".to_owned(),
            cmd: QuickCmd::NewConnection,
        });
        entries.push(QuickEntry {
            badge: "TOOLS",
            title: "Manage Command Snippets & Macros...".to_owned(),
            subtitle: "Create or edit reusable keystroke commands".to_owned(),
            search_haystack: "manage snippets macros commands scripts".to_owned(),
            cmd: QuickCmd::OpenSnippetsManager,
        });
        entries.push(QuickEntry {
            badge: "VAULT",
            title: "Encrypted Vault Backup / Import (.rustopvault)...".to_owned(),
            subtitle: "Argon2id + AES-256-GCM transfer & backup".to_owned(),
            search_haystack: "vault backup export import encrypt sync transfer".to_owned(),
            cmd: QuickCmd::OpenVaultModal,
        });
        if self.tray.is_supported() {
            entries.push(QuickEntry {
                badge: "TRAY",
                title: "Minimize to System Tray".to_owned(),
                subtitle: "Hide window while keeping sessions alive".to_owned(),
                search_haystack: "tray hide background minimize keep alive".to_owned(),
                cmd: QuickCmd::HideToTray,
            });
        }
        entries.push(QuickEntry {
            badge: "PRIVACY",
            title: if self.store.protect_from_capture {
                "Turn Off Screen Capture Shield".to_owned()
            } else {
                "Turn On Screen Capture Shield".to_owned()
            },
            subtitle: "Ctrl+Alt+P — hide window from OBS / Discord / screenshots".to_owned(),
            search_haystack: "shield capture privacy screen share obs discord".to_owned(),
            cmd: QuickCmd::ToggleCaptureShield,
        });
        entries.push(QuickEntry {
            badge: "PRIVACY",
            title: if mask {
                "Show IP Addresses & Usernames".to_owned()
            } else {
                "Mask IP Addresses & Usernames (Streamer Mode)".to_owned()
            },
            subtitle: "Toggle IP masking in UI and Jump List".to_owned(),
            search_haystack: "mask hide ip streamer mode privacy address".to_owned(),
            cmd: QuickCmd::ToggleMaskIp,
        });
        if self.store.lock.is_actively_configured() {
            entries.push(QuickEntry {
                badge: "LOCK",
                title: "Lock Rustop Now".to_owned(),
                subtitle: "Ctrl+Alt+L — require Windows Hello / PIN".to_owned(),
                search_haystack: "lock rustop pin hello security".to_owned(),
                cmd: QuickCmd::LockApp,
            });
        }
        entries.push(QuickEntry {
            badge: "LOCK",
            title: "App Lock & Security Settings...".to_owned(),
            subtitle: "Configure Windows Hello, Master PIN, and Idle Auto-Lock".to_owned(),
            search_haystack: "app lock security pin windows hello idle timeout settings".to_owned(),
            cmd: QuickCmd::OpenLockSettings,
        });

        let query_lower = self.quick_switch_query.trim().to_ascii_lowercase();
        let filtered: Vec<QuickEntry> = entries
            .into_iter()
            .filter(|e| {
                query_lower.is_empty()
                    || query_lower
                        .split_whitespace()
                        .all(|tok| e.search_haystack.contains(tok))
            })
            .collect();

        if filtered.is_empty() {
            self.quick_switch_selected = 0;
        } else if self.quick_switch_selected >= filtered.len() {
            self.quick_switch_selected = filtered.len() - 1;
        }

        let mut close_palette = false;
        let mut execute_cmd: Option<QuickCmd> = None;

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            close_palette = true;
        }
        if !filtered.is_empty() {
            if ctx.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                self.quick_switch_selected = (self.quick_switch_selected + 1) % filtered.len();
            } else if ctx.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                self.quick_switch_selected = if self.quick_switch_selected == 0 {
                    filtered.len() - 1
                } else {
                    self.quick_switch_selected - 1
                };
            }
        }

        let palette_w = 430.0_f32.min((ctx.content_rect().width() - 24.0).max(260.0));
        egui::Window::new("Quick Switch")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, 44.0))
            .frame(
                Frame::new()
                    .fill(if self.store.theme == ThemePreference::Dark {
                        Color32::from_rgb(24, 28, 36)
                    } else {
                        Color32::from_rgb(248, 250, 252)
                    })
                    .stroke(Stroke::new(1.2, Color32::from_rgb(0, 120, 215)))
                    .corner_radius(8.0)
                    .inner_margin(Margin::same(10)),
            )
            .show(ctx, |ui| {
                ui.set_width(palette_w);
                let search_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.quick_switch_query)
                        .hint_text("Jump to tab, saved server, or action... (↑/↓ Enter, Esc)")
                        .desired_width(f32::INFINITY),
                );
                if self.quick_switch_focus_needed {
                    self.quick_switch_focus_needed = false;
                    search_resp.request_focus();
                }
                if search_resp.changed() {
                    self.quick_switch_selected = 0;
                }
                if ctx.input(|i| i.key_pressed(egui::Key::Enter))
                    && let Some(item) = filtered.get(self.quick_switch_selected)
                {
                    execute_cmd = Some(item.cmd.clone());
                    close_palette = true;
                }

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(4.0);

                if filtered.is_empty() {
                    ui.label(RichText::new("No matching sessions, profiles, or actions.").weak());
                } else {
                    egui::ScrollArea::vertical()
                        .max_height(260.0)
                        .show(ui, |ui| {
                            for (idx, item) in filtered.iter().enumerate() {
                                let selected = idx == self.quick_switch_selected;
                                let row_bg = if selected {
                                    Color32::from_rgb(0, 110, 200)
                                } else {
                                    Color32::TRANSPARENT
                                };
                                let resp = Frame::new()
                                    .fill(row_bg)
                                    .corner_radius(5.0)
                                    .inner_margin(Margin::symmetric(8, 5))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            let badge_col = if selected {
                                                Color32::from_rgb(200, 230, 255)
                                            } else {
                                                Color32::from_rgb(100, 170, 240)
                                            };
                                            ui.label(
                                                RichText::new(item.badge)
                                                    .color(badge_col)
                                                    .monospace()
                                                    .size(10.0)
                                                    .strong(),
                                            );
                                            let title_col = if selected {
                                                Color32::WHITE
                                            } else {
                                                ui.visuals().text_color()
                                            };
                                            ui.label(
                                                RichText::new(&item.title)
                                                    .color(title_col)
                                                    .strong()
                                                    .size(12.5),
                                            );
                                            if !item.subtitle.is_empty() {
                                                ui.with_layout(
                                                    Layout::right_to_left(Align::Center),
                                                    |ui| {
                                                        let sub_col = if selected {
                                                            Color32::from_rgb(220, 236, 255)
                                                        } else {
                                                            ui.visuals().weak_text_color()
                                                        };
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&item.subtitle)
                                                                    .color(sub_col)
                                                                    .size(11.0),
                                                            )
                                                            .truncate(),
                                                        );
                                                    },
                                                );
                                            }
                                        });
                                    })
                                    .response
                                    .interact(egui::Sense::click());

                                if resp.hovered() {
                                    self.quick_switch_selected = idx;
                                }
                                if resp.clicked() {
                                    execute_cmd = Some(item.cmd.clone());
                                    close_palette = true;
                                }
                            }
                        });
                }
            });

        if close_palette {
            self.show_quick_switch = false;
        }

        if let Some(cmd) = execute_cmd {
            match cmd {
                QuickCmd::SwitchTab(sid) => {
                    self.active_view = ActiveView::Session(sid);
                    self.sync_window_title(ctx);
                }
                QuickCmd::ConnectProfile(prof) => {
                    let prof = *prof;
                    let creds = self.credentials_for_profile(&prof);
                    self.launcher.draft = prof.clone();
                    self.active_view = ActiveView::Launcher;
                    if self.is_fullscreen {
                        self.exit_fullscreen_to_windowed(ctx, None);
                    }
                    self.initiate_connect(ctx, prof, creds, None);
                }
                QuickCmd::ConnectRecentHost(host) => {
                    let mut prof = ConnectionProfile::default();
                    prof.general.computer = host;
                    self.launcher.draft = prof.clone();
                    self.active_view = ActiveView::Launcher;
                    if self.is_fullscreen {
                        self.exit_fullscreen_to_windowed(ctx, None);
                    }
                    self.initiate_connect(ctx, prof, SessionCredentials::default(), None);
                }
                QuickCmd::NewConnection => {
                    self.active_view = ActiveView::Launcher;
                    if self.is_fullscreen {
                        self.exit_fullscreen_to_windowed(ctx, None);
                    }
                }
                QuickCmd::ToggleWallView => self.toggle_wall_view(ctx),
                QuickCmd::ToggleFullscreen => {
                    if self.is_fullscreen {
                        self.exit_fullscreen_to_windowed(ctx, None);
                    } else {
                        if let Some(rect) = ctx.input(|i| i.viewport().inner_rect)
                            && rect.width() >= 640.0
                            && rect.height() >= 480.0
                        {
                            self.last_windowed_session_size = rect.size();
                        }
                        self.is_fullscreen = true;
                        ctx.send_viewport_cmd(ViewportCommand::Fullscreen(true));
                        if self.store.protect_from_capture {
                            self.capture_reapply_frames = 3;
                        }
                    }
                }
                QuickCmd::CopyScreenshot(sid) => self.copy_screenshot_for_session(ctx, sid),
                QuickCmd::SaveScreenshot(sid) => self.save_screenshot_for_session(sid),
                QuickCmd::ToggleRecording(sid) => self.toggle_recording_for_session(ctx, sid),
                QuickCmd::TypeClipboard(sid) => self.type_clipboard_for_session(ctx, sid),
                QuickCmd::RunSnippet(sid, body) => self.run_snippet_for_session(ctx, sid, &body),
                QuickCmd::ToggleMicrophone(sid) => self.toggle_microphone_for_session(ctx, sid),
                QuickCmd::OpenMicModal => self.open_mic_modal(),
                QuickCmd::OpenSnippetsManager => self.show_snippets_modal = true,
                QuickCmd::OpenVaultModal => {
                    self.show_vault_modal = true;
                    self.vault_status = None;
                }
                QuickCmd::HideToTray => self.hide_to_tray(ctx),
                QuickCmd::ToggleCaptureShield => self.toggle_capture_protection(ctx),
                QuickCmd::ToggleMaskIp => self.toggle_mask_addresses(ctx),
                QuickCmd::LockApp => self.trigger_lock(ctx, false),
                QuickCmd::OpenLockSettings => {
                    self.show_lock_settings_modal = true;
                    self.lock_setup_status = None;
                }
            }
        }
    }
}

impl eframe::App for RustopApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Keep OS-level Screen Capture Shield and redacted window title synced
        self.sync_capture_protection();
        self.sync_window_title(&ctx);

        // Drain native System Tray actions (Show / Quick Connect / Lock / Quit)
        for tray_act in self.tray.drain_actions() {
            match tray_act {
                TrayAction::ShowWindow => self.restore_from_tray(&ctx),
                TrayAction::QuickConnect(pid) => {
                    self.restore_from_tray(&ctx);
                    if !self.app_locked
                        && let Some(prof) =
                            self.store.profiles.iter().find(|p| p.id == pid).cloned()
                    {
                        let creds = self.credentials_for_profile(&prof);
                        self.launcher.draft = prof.clone();
                        self.active_view = ActiveView::Launcher;
                        self.initiate_connect(&ctx, prof, creds, None);
                    }
                }
                TrayAction::LockApp => {
                    self.trigger_lock(&ctx, false);
                    self.restore_from_tray(&ctx);
                }
                TrayAction::Quit => {
                    self.restore_from_tray(&ctx);
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }

        // Drain async Windows Hello availability & verification results
        while let Ok(avail) = self.hello_avail_rx.try_recv() {
            self.hello_available = avail;
        }
        while let Ok(res) = self.hello_rx.try_recv() {
            self.hello_pending = false;
            match res {
                Ok(true) => {
                    self.app_locked = false;
                    self.lock_pin_input.clear();
                    self.lock_error = None;
                    self.lock_failed_attempts = 0;
                    self.lock_cooldown_until = None;
                    self.last_activity = Instant::now();
                    self.sync_window_title(&ctx);
                }
                Ok(false) => {
                    self.lock_error = Some("Windows Hello verification was cancelled.".to_owned());
                    self.lock_focus_needed = true;
                }
                Err(msg) => {
                    self.lock_error = Some(msg);
                    self.lock_focus_needed = true;
                }
            }
        }

        // Idle Auto-Lock monitor (tracks pointer/keyboard activity and wakes periodically)
        if !self.app_locked
            && self.store.lock.is_actively_configured()
            && self.store.lock.idle_lock_minutes > 0
        {
            let had_activity =
                ctx.input(|i| !i.events.is_empty() || i.pointer.delta().length_sq() > 0.0);
            if had_activity {
                self.last_activity = Instant::now();
            } else {
                let limit = Duration::from_secs(u64::from(self.store.lock.idle_lock_minutes) * 60);
                if self.last_activity.elapsed() >= limit {
                    self.trigger_lock(&ctx, true);
                } else {
                    ctx.request_repaint_after(Duration::from_secs(1));
                }
            }
        }

        // When locked, render ONLY the opaque lock screen (zero sensitive Launcher/RDP pixels!)
        if self.app_locked {
            self.render_lock_screen(ui, &ctx);
            return;
        }

        // Global shortcuts when not inside a live connected RDP canvas (viewer handles them when connected)
        let active_session_connected = match self.active_view {
            ActiveView::Session(sid) => self.sessions.iter().any(|s| {
                s.id == sid
                    && s.shared
                        .lock()
                        .is_ok_and(|st| st.state == SessionState::Connected)
            }),
            ActiveView::Launcher | ActiveView::Wall => false,
        };
        if !active_session_connected {
            if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && i.key_pressed(egui::Key::P)) {
                self.toggle_capture_protection(&ctx);
            }
            if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && i.key_pressed(egui::Key::K)) {
                if self.show_quick_switch {
                    self.show_quick_switch = false;
                } else {
                    self.open_quick_switch();
                }
            }
            if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && i.key_pressed(egui::Key::G)) {
                self.toggle_wall_view(&ctx);
            }
            if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && i.key_pressed(egui::Key::L))
                && self.store.lock.is_actively_configured()
            {
                self.trigger_lock(&ctx, false);
            }
        }

        // Drive WireGuard-aware automatic reconnect & post-connect microphone status check
        self.poll_session_auto_reconnect(&ctx);
        self.poll_mic_status(&ctx);

        while let Ok(res) = self.ping_rx.try_recv() {
            self.launcher.ping_status = Some(res);
        }
        while let Ok(res) = self.wg_test_rx.try_recv() {
            self.launcher.wg_test_status = Some(res);
        }
        while let Ok(res) = self.ssh_test_rx.try_recv() {
            self.launcher.ssh_test_status = Some(res);
        }
        while let Ok(upd) = self.probe_rx.try_recv() {
            self.launcher
                .online_statuses
                .insert(upd.profile_id, upd.status);
        }
        while let Ok(ready) = self.reboot_rx.try_recv() {
            self.reboot_watch = None;
            let title = if self.store.mask_addresses {
                "Protected Host".to_owned()
            } else {
                ready.profile.display_title()
            };
            self.show_toast(
                &ctx,
                true,
                format!(
                    "'{title}' is back online ({} ms) — reconnecting!",
                    ready.rtt_ms
                ),
            );
            if let Some(sid) = ready.session_id
                && self.sessions.iter().any(|s| s.id == sid)
            {
                self.reconnect_session_in_place(&ctx, sid, 0, true);
            } else {
                let creds = self.credentials_for_profile(&ready.profile);
                self.initiate_connect(&ctx, ready.profile, creds, None);
            }
        }

        // Drag-and-drop WireGuard `.conf` (or `.rdp`) files directly onto the Launcher window!
        if matches!(self.active_view, ActiveView::Launcher)
            && self.active_cert_prompt.is_none()
            && self.pending_cred_prompt.is_none()
            && self.connecting_session.is_none()
        {
            let dropped_files = ctx.input(|i| i.raw.dropped_files.clone());
            for file in dropped_files {
                let path = file.path().to_path_buf();
                let fname = path.file_name().and_then(|n| n.to_str()).map(str::to_owned);

                let lower_name = fname.as_deref().unwrap_or("").to_ascii_lowercase();
                if lower_name.ends_with(".rdp") {
                    match import_rdp_file(&path) {
                        Ok(prof) => {
                            let title = prof.display_title();
                            self.launcher.draft = prof;
                            self.launcher.status_banner =
                                Some((true, format!("Loaded .rdp settings for '{title}'.")));
                        }
                        Err(err) => {
                            self.launcher.status_banner =
                                Some((false, format!("Open .rdp failed: {err}")));
                        }
                    }
                } else {
                    let content_res = if path.exists() {
                        std::fs::read_to_string(&path).map_err(|e| e.to_string())
                    } else {
                        file.bytes()
                            .and_then(|b| String::from_utf8(b).map_err(|e| e.to_string()))
                    };
                    match content_res {
                        Ok(text) => self.apply_wireguard_conf_text(&ctx, &text, fname),
                        Err(err) => {
                            self.launcher.status_banner =
                                Some((false, format!("Could not read dropped file: {err}")));
                        }
                    }
                }
            }
        }

        // Pull interactive certificate verification prompt if one arrived during handshake
        if self.active_cert_prompt.is_none()
            && let Ok(prompt) = self.cert_prompt_rx.try_recv()
        {
            self.active_cert_prompt = Some(prompt);
            self.ensure_compact_size(&ctx, CERT_PROMPT_SIZE);
        }

        // Advance in-flight compact connection (promotes to full RDP viewer once Connected!)
        self.poll_connecting_session(&ctx);

        if self.startup_auto_connect {
            self.startup_auto_connect = false;
            let profile = self.launcher.draft.clone();
            let creds = self.credentials_for_profile(&profile);
            self.initiate_connect(&ctx, profile, creds, None);
        }

        self.render_top_tab_bar(ui);

        // Live Reboot Watchdog status bar when watching from Launcher
        if matches!(self.active_view, ActiveView::Launcher)
            && let Some(watch) = &self.reboot_watch
            && watch.session_id.is_none()
        {
            let label = watch.target_label.clone();
            let secs = watch.elapsed_secs();
            let mut cancel_watch = false;
            ctx.request_repaint_after(Duration::from_millis(500));
            egui::Panel::bottom("rustop_reboot_watch_bar")
                .exact_size(30.0)
                .show(ui, |ui| {
                    ui.horizontal_centered(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new(format!(
                                "Waiting for '{label}' to come online... ({secs}s)"
                            ))
                            .color(Color32::from_rgb(75, 210, 135))
                            .size(12.0),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Cancel").clicked() {
                                cancel_watch = true;
                            }
                        });
                    });
                });
            if cancel_watch && let Some(w) = self.reboot_watch.take() {
                w.cancel();
            }
        }

        match self.active_view {
            ActiveView::Launcher => {
                // Ensure the OS keyboard hook is completely off in Launcher / Credential / Cert views
                self.kbd_hook.set_mode(HookCaptureMode::Off);
                let _ = self.kbd_hook.drain_events();

                // Priority order inside the compact window (zero overlapping modals ever!):
                // 1. Certificate Verification -> 2. Credential Prompt -> 3. Connecting Progress -> 4. Main Launcher
                if self.active_cert_prompt.is_some() {
                    self.render_compact_cert_view(ui, &ctx);
                } else if self.pending_cred_prompt.is_some() {
                    self.render_compact_credential_view(ui, &ctx);
                } else if self.connecting_session.is_some() {
                    self.render_compact_connecting_view(ui, &ctx);
                } else {
                    let actions = self.launcher.show(ui, &mut self.store);
                    self.handle_launcher_actions(&ctx, actions);
                }
            }
            ActiveView::Wall => {
                self.kbd_hook.set_mode(HookCaptureMode::Off);
                let _ = self.kbd_hook.drain_events();
                let wall_actions =
                    show_wall_view(ui, &mut self.sessions, self.store.mask_addresses);
                for wa in wall_actions {
                    match wa {
                        WallAction::OpenSession(sid) => {
                            self.active_view = ActiveView::Session(sid);
                            self.sync_window_title(&ctx);
                        }
                        WallAction::ReconnectSession(sid) => {
                            self.reconnect_session_in_place(&ctx, sid, 0, true);
                        }
                        WallAction::CloseSession(sid) => {
                            self.close_session(&ctx, sid);
                        }
                        WallAction::NewConnection => {
                            self.active_view = ActiveView::Launcher;
                            self.sync_window_title(&ctx);
                        }
                    }
                }
            }
            ActiveView::Session(sid) => {
                let mut viewer_actions = Vec::new();
                let current_toast = self.active_toast();
                let lock_configured = self.store.lock.is_actively_configured();
                let reboot_watch_secs = self
                    .reboot_watch
                    .as_ref()
                    .filter(|w| w.session_id == Some(sid))
                    .map(RebootWatchdog::elapsed_secs);
                if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
                    let modal_active = self.show_help_modal
                        || self.show_lock_settings_modal
                        || self.show_snippets_modal
                        || self.show_vault_modal
                        || self.show_mic_modal
                        || self.show_trusted_certs_modal
                        || self.show_clear_data_confirm
                        || self.show_quick_switch;
                    if modal_active {
                        self.kbd_hook.set_mode(HookCaptureMode::Off);
                        let _ = self.kbd_hook.drain_events();
                    }
                    viewer_actions = show_session_viewer(
                        ui,
                        session,
                        self.is_fullscreen,
                        &mut self.show_diagnostics,
                        self.store.protect_from_capture,
                        self.store.mask_addresses,
                        lock_configured,
                        &self.store.snippets,
                        reboot_watch_secs,
                        current_toast.as_ref().map(|(ok, m)| (*ok, m.as_str())),
                        modal_active,
                        &self.kbd_hook,
                    );
                    if modal_active {
                        self.kbd_hook.set_mode(HookCaptureMode::Off);
                    }
                } else {
                    self.kbd_hook.set_mode(HookCaptureMode::Off);
                    self.active_view = ActiveView::Launcher;
                }

                for act in viewer_actions {
                    match act {
                        ViewerAction::Minimize => {
                            if self.store.minimize_to_tray && self.tray.is_supported() {
                                self.hide_to_tray(&ctx);
                            } else {
                                ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
                            }
                        }
                        ViewerAction::ToggleFullscreen => {
                            if self.is_fullscreen {
                                self.exit_fullscreen_to_windowed(&ctx, None);
                            } else {
                                if let Some(rect) = ctx.input(|i| i.viewport().inner_rect)
                                    && rect.width() >= 640.0
                                    && rect.height() >= 480.0
                                {
                                    self.last_windowed_session_size = rect.size();
                                }
                                self.is_fullscreen = true;
                                ctx.send_viewport_cmd(ViewportCommand::Fullscreen(true));
                                if self.store.protect_from_capture {
                                    self.capture_reapply_frames = 3;
                                }
                            }
                        }
                        ViewerAction::DragUnmaximize(pos) => {
                            if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
                                session.release_all_input();
                            }
                            self.exit_fullscreen_to_windowed(&ctx, Some(pos));
                        }
                        ViewerAction::ToggleCaptureProtection => {
                            self.toggle_capture_protection(&ctx);
                        }
                        ViewerAction::ToggleMaskAddresses => {
                            self.toggle_mask_addresses(&ctx);
                        }
                        ViewerAction::Disconnect => {
                            if self
                                .reboot_watch
                                .as_ref()
                                .is_some_and(|w| w.session_id == Some(sid))
                                && let Some(w) = self.reboot_watch.take()
                            {
                                w.cancel();
                            }
                            self.close_session(&ctx, sid);
                        }
                        ViewerAction::Reconnect => {
                            if self
                                .reboot_watch
                                .as_ref()
                                .is_some_and(|w| w.session_id == Some(sid))
                                && let Some(w) = self.reboot_watch.take()
                            {
                                w.cancel();
                            }
                            self.reconnect_session_in_place(&ctx, sid, 0, true);
                        }
                        ViewerAction::CancelAutoReconnect => {
                            if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
                                session.auto_reconnect_next_at = None;
                                session.auto_reconnect_cancelled = true;
                            }
                        }
                        ViewerAction::WaitForReboot => {
                            if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
                                session.auto_reconnect_next_at = None;
                                session.auto_reconnect_cancelled = true;
                                let prof = session.profile.clone();
                                self.start_reboot_watch(&ctx, Some(sid), prof);
                            }
                        }
                        ViewerAction::CancelRebootWatch => {
                            if let Some(w) = self.reboot_watch.take() {
                                w.cancel();
                            }
                        }
                        ViewerAction::BackToLauncher => {
                            self.active_view = ActiveView::Launcher;
                            if self.is_fullscreen {
                                self.exit_fullscreen_to_windowed(&ctx, None);
                            }
                        }
                        ViewerAction::SaveScreenshot => {
                            self.save_screenshot_for_session(sid);
                        }
                        ViewerAction::CopyScreenshot => {
                            self.copy_screenshot_for_session(&ctx, sid);
                        }
                        ViewerAction::TypeClipboard => {
                            self.type_clipboard_for_session(&ctx, sid);
                        }
                        ViewerAction::OpenQuickSwitch => {
                            self.open_quick_switch();
                        }
                        ViewerAction::ToggleWallView => {
                            self.toggle_wall_view(&ctx);
                        }
                        ViewerAction::ToggleRecording => {
                            self.toggle_recording_for_session(&ctx, sid);
                        }
                        ViewerAction::RunSnippet(body) => {
                            self.run_snippet_for_session(&ctx, sid, &body);
                        }
                        ViewerAction::OpenSnippetsManager => {
                            self.show_snippets_modal = true;
                        }
                        ViewerAction::ToggleMicrophone => {
                            self.toggle_microphone_for_session(&ctx, sid);
                        }
                        ViewerAction::OpenMicDiagnostics => {
                            self.open_mic_modal();
                        }
                        ViewerAction::LockApp => {
                            self.trigger_lock(&ctx, false);
                        }
                        ViewerAction::DropFiles(paths) => {
                            let rt_handle = self.rt.handle().clone();
                            let drop_res = self
                                .sessions
                                .iter_mut()
                                .find(|s| s.id == sid)
                                .map(|s| s.transfer_dropped_files(&rt_handle, &paths));
                            if let Some(res) = drop_res {
                                match res {
                                    Ok(msg) => self.show_toast(&ctx, true, msg),
                                    Err(err) => {
                                        self.show_toast(&ctx, false, format!("File drop: {err:#}"))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        self.render_utility_modals(&ctx);
        self.render_quick_switch_palette(&ctx);

        // Visual drag-and-drop highlight when hovering a WireGuard `.conf` or `.rdp` file over Launcher
        if matches!(self.active_view, ActiveView::Launcher)
            && !ctx.input(|i| i.raw.hovered_files.is_empty())
        {
            let rect = ctx.content_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                ui.make_persistent_id("wg_drop_overlay"),
            ));
            painter.rect_filled(rect, 0.0, Color32::from_rgba_unmultiplied(16, 26, 44, 215));
            painter.rect_stroke(
                rect.shrink(12.0),
                8.0,
                Stroke::new(2.0, Color32::from_rgb(72, 205, 130)),
                egui::StrokeKind::Inside,
            );
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "Drop WireGuard .conf file to load tunnel",
                egui::FontId::proportional(16.0),
                Color32::WHITE,
            );
        }
    }

    fn on_exit(&mut self) {
        self.kbd_hook.set_mode(HookCaptureMode::Off);
        if let Some(mut s) = self.connecting_session.take() {
            s.disconnect();
        }
        for session in &mut self.sessions {
            session.disconnect();
        }
    }
}

fn load_keyring_passwords_into_launcher(launcher: &mut LauncherState) {
    if let Some(pw) = CredentialStore::get_rdp_password(launcher.draft.id) {
        launcher.password_input = pw;
        launcher.password_loaded_from_keyring = true;
    } else {
        launcher.password_input.clear();
        launcher.password_loaded_from_keyring = false;
    }
    if let Some(gw) = CredentialStore::get_gateway_password(launcher.draft.id) {
        launcher.gateway_password_input = gw;
    } else {
        launcher.gateway_password_input.clear();
    }
    if let Some(wg_priv) = launcher
        .draft
        .advanced
        .wireguard
        .saved_tunnel_id
        .and_then(CredentialStore::get_wg_tunnel_private_key)
        .or_else(|| CredentialStore::get_wg_private_key(launcher.draft.id))
    {
        launcher.wg_secrets.private_key = wg_priv;
        launcher.wg_secrets.preshared_key = launcher
            .draft
            .advanced
            .wireguard
            .saved_tunnel_id
            .and_then(CredentialStore::get_wg_tunnel_preshared_key)
            .or_else(|| CredentialStore::get_wg_preshared_key(launcher.draft.id))
            .unwrap_or_default();
        launcher.wg_key_loaded_from_keyring = true;
    } else {
        launcher.wg_secrets = WireGuardSecrets::default();
        launcher.wg_key_loaded_from_keyring = false;
    }
    launcher.ssh_secrets = SshJumpSecrets {
        password: CredentialStore::get_ssh_password(launcher.draft.id).unwrap_or_default(),
        key_passphrase: CredentialStore::get_ssh_key_passphrase(launcher.draft.id)
            .unwrap_or_default(),
    };
}

fn apply_theme(ctx: &egui::Context, pref: ThemePreference) {
    let mut visuals = match pref {
        ThemePreference::Dark => egui::Visuals::dark(),
        ThemePreference::Light => {
            let mut v = egui::Visuals::light();
            v.panel_fill = Color32::from_rgb(240, 240, 240);
            v.extreme_bg_color = Color32::WHITE;
            v.widgets.inactive.bg_fill = Color32::from_rgb(251, 251, 251);
            v.widgets.inactive.weak_bg_fill = Color32::from_rgb(251, 251, 251);
            v.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(198, 198, 198));
            v.widgets.hovered.bg_fill = Color32::from_rgb(229, 241, 251);
            v.widgets.hovered.weak_bg_fill = Color32::from_rgb(229, 241, 251);
            v.widgets.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 120, 215));
            v
        }
    };
    visuals.selection.bg_fill = Color32::from_rgb(0, 120, 215);
    ctx.set_visuals(visuals);
}
