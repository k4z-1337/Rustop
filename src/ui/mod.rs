pub mod launcher;
pub mod viewer;

use std::sync::{Arc, Mutex};
use std::time::Duration;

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
use crate::privacy::{apply_capture_protection, mask_host, safe_window_title};
use crate::profile::{ConnectionProfile, ProfileStore, ScalingMode, ThemePreference};
use crate::rdp_file::{export_rdp_file, import_rdp_file};
use crate::session::{
    ActiveSession, CertTrustDecision, CertTrustPrompt, SessionCredentials, SessionState,
    classify_auth_failure,
};
use crate::ui::launcher::{COMPACT_SIZE, EXPANDED_SIZE, LauncherAction, LauncherState};
use crate::ui::viewer::{ViewerAction, show_session_viewer};
use crate::win_hook::{HookCaptureMode, SystemKeyboardHook};
use crate::wireguard::{WireGuardSecrets, parse_wireguard_conf, probe_wireguard_tunnel};
use crate::wol::{probe_tcp_latency, send_wake_on_lan};

const CRED_PROMPT_SIZE: [f32; 2] = [476.0, 325.0];
const CERT_PROMPT_SIZE: [f32; 2] = [476.0, 395.0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Launcher,
    Session(Uuid),
}

struct PendingCredentialPrompt {
    profile: ConnectionProfile,
    username: String,
    domain: String,
    password: String,
    gateway_password: String,
    wireguard_secrets: WireGuardSecrets,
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
    show_clear_data_confirm: bool,
    public_mode: bool,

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

    // Async TCP ping & WireGuard probe result channels
    ping_tx: std::sync::mpsc::Sender<(bool, String)>,
    ping_rx: std::sync::mpsc::Receiver<(bool, String)>,
    wg_test_tx: std::sync::mpsc::Sender<(bool, String)>,
    wg_test_rx: std::sync::mpsc::Receiver<(bool, String)>,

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
        let kbd_hook = SystemKeyboardHook::new(cc.egui_ctx.clone());
        let initial_protect = store.protect_from_capture;

        Ok(Self {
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
            show_clear_data_confirm: false,
            public_mode: cli.public_mode,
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
            startup_auto_connect,
            kbd_hook,
        })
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
        self.sync_window_title(ctx);
    }

    fn sync_window_title(&mut self, ctx: &egui::Context) {
        let session_title = match self.active_view {
            ActiveView::Session(sid) => self
                .sessions
                .iter()
                .find(|s| s.id == sid)
                .map(|s| s.title.as_str()),
            ActiveView::Launcher => None,
        };
        let desired = safe_window_title(
            session_title,
            self.store.protect_from_capture,
            self.store.mask_addresses,
        );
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
        if !ids.contains(&self.launcher.draft.id) {
            ids.push(self.launcher.draft.id);
        }
        let creds_removed = CredentialStore::delete_all_rustop_credentials(&ids);

        self.store.clear_all_stored_connections();
        let _ = self.store.save_default();
        clear_jump_list();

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
        } else if self.launcher.draft.advanced.wireguard.is_active() {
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
        rdp_password: String,
        gateway_password: String,
        wireguard_secrets: WireGuardSecrets,
        error_message: Option<String>,
    ) {
        let (host, _) = profile.general.resolved_host_port();
        if host.is_empty() {
            self.launcher.status_banner =
                Some((false, "Enter a remote computer name first.".to_owned()));
            return;
        }
        if profile.advanced.wireguard.is_active() && wireguard_secrets.private_key.trim().is_empty()
        {
            self.launcher.status_banner = Some((
                false,
                "WireGuard PrivateKey is missing — open Options → WireGuard and reload your .conf file."
                    .to_owned(),
            ));
            return;
        }

        let needs_gw_pw = profile.advanced.gateway.mode != crate::profile::GatewayMode::DoNotUse
            && !profile.advanced.gateway.hostname.trim().is_empty()
            && !profile.advanced.gateway.use_same_credentials
            && gateway_password.is_empty();

        // Classic mstsc.exe flow: prompt cleanly in the compact window whenever credentials are missing or failed
        if error_message.is_some()
            || profile.general.always_prompt_credentials
            || (profile.advanced.enable_nla
                && (rdp_password.is_empty() || profile.general.username.trim().is_empty()))
            || needs_gw_pw
        {
            self.pending_cred_prompt = Some(PendingCredentialPrompt {
                username: profile.general.username.clone(),
                domain: profile.general.domain.clone(),
                password: if error_message.is_some() {
                    String::new()
                } else {
                    rdp_password
                },
                gateway_password,
                wireguard_secrets,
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

        self.start_connecting_session(
            ctx,
            profile,
            SessionCredentials {
                rdp_password,
                gateway_password,
                wireguard_secrets,
            },
        );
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
                        self.initiate_connect(
                            ctx,
                            profile,
                            String::new(),
                            self.launcher.gateway_password_input.clone(),
                            self.launcher.wg_secrets.clone(),
                            Some(friendly_auth_msg),
                        );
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
        }

        match self.store.save_default() {
            Ok(()) => {
                if !self.public_mode {
                    sync_jump_list(&self.store);
                }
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
                    let wg_sec = self.launcher.wg_secrets.clone();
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
                    self.initiate_connect(ctx, profile, pw, gw_pw, wg_sec, None);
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

        // Keep OS-level Screen Capture Shield and redacted window title synced
        self.sync_capture_protection();
        self.sync_window_title(&ctx);

        // Global Ctrl+Alt+P shortcut toggles Screen Capture Protection while on Launcher/modals
        if matches!(self.active_view, ActiveView::Launcher)
            && ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && i.key_pressed(egui::Key::P))
        {
            self.toggle_capture_protection(&ctx);
        }
        let active_sid = match self.active_view {
            ActiveView::Session(sid) => Some(sid),
            ActiveView::Launcher => None,
        };
        let mut req_fullscreen = false;
        let mut req_screenshot: Option<Uuid> = None;
        let mut req_toggle_shield = false;
        let mut req_toggle_mask = false;
        let mask_addresses = self.store.mask_addresses;
        let protect_from_capture = self.store.protect_from_capture;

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
                            if ui
                                .small_button("Shot")
                                .on_hover_text("Save remote desktop screenshot as PNG")
                                .clicked()
                            {
                                req_screenshot = Some(sid);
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
        if let Some(sid) = req_screenshot {
            self.save_screenshot_for_session(sid);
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
                    ui.label("• Ctrl+Alt+Enter: Toggle Full Screen");
                    ui.label("• Ctrl+Alt+P: Toggle Screen Capture Protection");
                    ui.label("• Keys ▾ bar: Send Ctrl+Alt+Del, Win, Alt+Tab");
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("CLI: rustop /v:host[:port] /u:user /f /w:W /h:H /admin")
                            .small()
                            .weak(),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Trusted Certificates...").clicked() {
                            self.show_trusted_certs_modal = true;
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
}

impl eframe::App for RustopApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Keep OS-level Screen Capture Shield and redacted window title synced
        self.sync_capture_protection();
        self.sync_window_title(&ctx);

        // Global Ctrl+Alt+P shortcut toggles Screen Capture Protection while on Launcher/modals
        if matches!(self.active_view, ActiveView::Launcher)
            && ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && i.key_pressed(egui::Key::P))
        {
            self.toggle_capture_protection(&ctx);
        }

        while let Ok(res) = self.ping_rx.try_recv() {
            self.launcher.ping_status = Some(res);
        }
        while let Ok(res) = self.wg_test_rx.try_recv() {
            self.launcher.wg_test_status = Some(res);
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
            let pw = self.launcher.password_input.clone();
            let gw_pw = self.launcher.gateway_password_input.clone();
            let wg_sec = self.launcher.wg_secrets.clone();
            self.initiate_connect(&ctx, profile, pw, gw_pw, wg_sec, None);
        }

        self.render_top_tab_bar(ui);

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
            ActiveView::Session(sid) => {
                let mut viewer_actions = Vec::new();
                if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
                    let modal_active = self.show_help_modal
                        || self.show_trusted_certs_modal
                        || self.show_clear_data_confirm;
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
                            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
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
                            self.close_session(&ctx, sid);
                        }
                        ViewerAction::Reconnect => {
                            if let Some(idx) = self.sessions.iter().position(|s| s.id == sid) {
                                let profile = self.sessions[idx].profile.clone();
                                self.close_session(&ctx, sid);
                                let pw = CredentialStore::get_rdp_password(profile.id)
                                    .unwrap_or_else(|| self.launcher.password_input.clone());
                                let gw_pw = CredentialStore::get_gateway_password(profile.id)
                                    .unwrap_or_else(|| {
                                        self.launcher.gateway_password_input.clone()
                                    });
                                let wg_sec = WireGuardSecrets {
                                    private_key: CredentialStore::get_wg_private_key(profile.id)
                                        .unwrap_or_else(|| {
                                            self.launcher.wg_secrets.private_key.clone()
                                        }),
                                    preshared_key: CredentialStore::get_wg_preshared_key(
                                        profile.id,
                                    )
                                    .unwrap_or_else(|| {
                                        self.launcher.wg_secrets.preshared_key.clone()
                                    }),
                                };
                                self.initiate_connect(&ctx, profile, pw, gw_pw, wg_sec, None);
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
                    }
                }
            }
        }

        self.render_utility_modals(&ctx);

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
    if let Some(wg_priv) = CredentialStore::get_wg_private_key(launcher.draft.id) {
        launcher.wg_secrets.private_key = wg_priv;
        launcher.wg_secrets.preshared_key =
            CredentialStore::get_wg_preshared_key(launcher.draft.id).unwrap_or_default();
        launcher.wg_key_loaded_from_keyring = true;
    } else {
        launcher.wg_secrets = WireGuardSecrets::default();
        launcher.wg_key_loaded_from_keyring = false;
    }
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
