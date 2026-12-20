pub mod launcher;
pub mod viewer;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use egui::{Align, Color32, Frame, Layout, RichText, Stroke, Vec2, ViewportCommand};
use tracing::{error, info};
use uuid::Uuid;

use crate::certs::TrustedCertStore;
use crate::cli::CliArgs;
use crate::credentials::CredentialStore;
use crate::profile::{ConnectionProfile, ProfileStore, ThemePreference};
use crate::rdp_file::{export_rdp_file, import_rdp_file};
use crate::session::{
    ActiveSession, CertTrustDecision, CertTrustPrompt, SessionCredentials, SessionState,
};
use crate::ui::launcher::{COMPACT_SIZE, EXPANDED_SIZE, LauncherAction, LauncherState};
use crate::ui::viewer::{ViewerAction, show_session_viewer};
use crate::wol::{probe_tcp_latency, send_wake_on_lan};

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
    save_to_keyring: bool,
    needs_gateway_password: bool,
}

/// Top-level Rustop GUI application hosting the classic mstsc-style Launcher,
/// GPU-accelerated multi-session RDP tabs, and security dialogs.
pub struct RustopApp {
    rt: tokio::runtime::Runtime,
    store: ProfileStore,
    trusted_certs: Arc<Mutex<TrustedCertStore>>,
    launcher: LauncherState,
    sessions: Vec<ActiveSession>,
    active_view: ActiveView,
    is_fullscreen: bool,
    show_diagnostics: bool,
    show_trusted_certs_modal: bool,
    show_help_modal: bool,
    public_mode: bool,

    // Interactive security & credential dialogs
    cert_prompt_tx: std::sync::mpsc::Sender<CertTrustPrompt>,
    cert_prompt_rx: std::sync::mpsc::Receiver<CertTrustPrompt>,
    active_cert_prompt: Option<CertTrustPrompt>,
    pending_cred_prompt: Option<PendingCredentialPrompt>,

    // Async TCP ping result channel
    ping_tx: std::sync::mpsc::Sender<(bool, String)>,
    ping_rx: std::sync::mpsc::Receiver<(bool, String)>,

    // One-shot startup auto-connect (for `rustop /v:...` or `rustop file.rdp`)
    startup_auto_connect: bool,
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

        // Resolve initial profile from CLI: --profile > .rdp file > first saved profile / blank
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
        } else if let Some(first) = store.profiles.first() {
            launcher.draft = first.clone();
        }

        // Apply CLI overrides (classic mstsc /v:, /f, /w:, /h:, /admin, etc.)
        cli.apply_to_profile(&mut launcher.draft);

        // Preload saved password from native OS Keyring if present
        if !cli.public_mode {
            load_keyring_passwords_into_launcher(&mut launcher);
        }

        let (cert_prompt_tx, cert_prompt_rx) = std::sync::mpsc::channel();
        let (ping_tx, ping_rx) = std::sync::mpsc::channel();

        Ok(Self {
            rt,
            store,
            trusted_certs,
            launcher,
            sessions: Vec::new(),
            active_view: ActiveView::Launcher,
            is_fullscreen: false,
            show_diagnostics: false,
            show_trusted_certs_modal: false,
            show_help_modal: false,
            public_mode: cli.public_mode,
            cert_prompt_tx,
            cert_prompt_rx,
            active_cert_prompt: None,
            pending_cred_prompt: None,
            ping_tx,
            ping_rx,
            startup_auto_connect,
        })
    }

    fn sync_launcher_window_size(&self, ctx: &egui::Context) {
        if self.sessions.is_empty() && !self.is_fullscreen {
            let sz = if self.launcher.show_options {
                EXPANDED_SIZE
            } else {
                COMPACT_SIZE
            };
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(sz[0], sz[1])));
        }
    }

    fn initiate_connect(
        &mut self,
        ctx: &egui::Context,
        profile: ConnectionProfile,
        rdp_password: String,
        gateway_password: String,
    ) {
        let (host, _) = profile.general.resolved_host_port();
        if host.is_empty() {
            self.launcher.status_banner =
                Some((false, "Enter a remote computer name first.".to_owned()));
            return;
        }

        let needs_gw_pw = profile.advanced.gateway.mode != crate::profile::GatewayMode::DoNotUse
            && !profile.advanced.gateway.hostname.trim().is_empty()
            && !profile.advanced.gateway.use_same_credentials
            && gateway_password.is_empty();

        // Prompt interactively if `/prompt` is enabled or NLA requires credentials that aren't filled yet
        if profile.general.always_prompt_credentials
            || (profile.advanced.enable_nla && rdp_password.is_empty())
            || needs_gw_pw
        {
            self.pending_cred_prompt = Some(PendingCredentialPrompt {
                username: profile.general.username.clone(),
                domain: profile.general.domain.clone(),
                password: rdp_password,
                gateway_password,
                save_to_keyring: profile.general.save_credentials && !self.public_mode,
                needs_gateway_password: needs_gw_pw,
                profile,
            });
            return;
        }

        self.spawn_session(
            ctx,
            profile,
            SessionCredentials {
                rdp_password,
                gateway_password,
            },
        );
    }

    fn spawn_session(
        &mut self,
        ctx: &egui::Context,
        profile: ConnectionProfile,
        creds: SessionCredentials,
    ) {
        if !self.public_mode {
            self.store
                .mark_connected(profile.id, &profile.general.computer);
            let _ = self.store.save_default();
        }

        let wants_fullscreen = profile.display.fullscreen;
        let (w, h) = profile.display.sanitized_dimensions();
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
                let sid = session.id;
                let title = session.title.clone();
                info!(%sid, %title, "Started Rustop RDP session");
                self.sessions.push(session);
                self.active_view = ActiveView::Session(sid);
                self.launcher.status_banner = None;
                ctx.send_viewport_cmd(ViewportCommand::Title(format!("{title} — Rustop")));
                if wants_fullscreen {
                    self.is_fullscreen = true;
                    ctx.send_viewport_cmd(ViewportCommand::Fullscreen(true));
                } else {
                    let win_w = f32::from(w).clamp(800.0, 1366.0);
                    let win_h = (f32::from(h) + 34.0).clamp(540.0, 820.0);
                    ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(win_w, win_h)));
                }
            }
            Err(err) => {
                error!(%err, "Failed to start RDP session");
                self.launcher.status_banner = Some((false, format!("Connection error: {err:#}")));
            }
        }
    }

    fn close_session(&mut self, ctx: &egui::Context, sid: Uuid) {
        if let Some(idx) = self.sessions.iter().position(|s| s.id == sid) {
            let mut removed = self.sessions.remove(idx);
            removed.disconnect();
        }
        if self.active_view == ActiveView::Session(sid) {
            if let Some(last) = self.sessions.last() {
                self.active_view = ActiveView::Session(last.id);
                ctx.send_viewport_cmd(ViewportCommand::Title(format!("{} — Rustop", last.title)));
            } else {
                self.active_view = ActiveView::Launcher;
                ctx.send_viewport_cmd(ViewportCommand::Title("Rustop".to_owned()));
                if self.is_fullscreen {
                    self.is_fullscreen = false;
                    ctx.send_viewport_cmd(ViewportCommand::Fullscreen(false));
                }
                self.sync_launcher_window_size(ctx);
            }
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
        }

        match self.store.save_default() {
            Ok(()) => {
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
                    let profile = self.launcher.draft.clone();
                    let pw = self.launcher.password_input.clone();
                    let gw_pw = self.launcher.gateway_password_input.clone();
                    if profile.general.save_credentials && !self.public_mode && !pw.is_empty() {
                        let _ = CredentialStore::set_rdp_password(profile.id, &pw);
                    }
                    if profile.general.save_credentials && !self.public_mode && !gw_pw.is_empty() {
                        let _ = CredentialStore::set_gateway_password(profile.id, &gw_pw);
                    }
                    self.initiate_connect(ctx, profile, pw, gw_pw);
                }
                LauncherAction::SaveProfile => self.save_current_profile(false),
                LauncherAction::SaveProfileAs => self.save_current_profile(true),
                LauncherAction::NewProfile => {
                    self.launcher.draft = ConnectionProfile::default();
                    self.launcher.password_input.clear();
                    self.launcher.gateway_password_input.clear();
                    self.launcher.password_loaded_from_keyring = false;
                    self.launcher.ping_status = None;
                    self.launcher.status_banner = None;
                }
                LauncherAction::SelectProfile(id) => {
                    if let Some(p) = self.store.profiles.iter().find(|p| p.id == id).cloned() {
                        self.launcher.draft = p;
                        self.launcher.ping_status = None;
                        self.launcher.status_banner = None;
                        load_keyring_passwords_into_launcher(&mut self.launcher);
                    }
                }
                LauncherAction::DeleteProfile(id) => {
                    if let Some(removed) = self.store.remove_profile(id) {
                        CredentialStore::delete_all_for_profile(id);
                        let _ = self.store.save_default();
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
                    self.launcher.password_loaded_from_keyring = false;
                    self.launcher.status_banner =
                        Some((true, "Removed saved credentials.".to_owned()));
                }
                LauncherAction::OpenHelp => {
                    self.show_help_modal = true;
                }
                LauncherAction::OpenTrustedCerts => {
                    self.show_trusted_certs_modal = true;
                }
                LauncherAction::ToggleOptions(_) => {
                    self.sync_launcher_window_size(ctx);
                }
            }
        }
    }

    /// Only shown when 1+ active sessions exist (keeps the standalone Launcher 100% clean like mstsc.exe!).
    fn render_top_tab_bar(&mut self, ui: &mut egui::Ui) {
        if self.sessions.is_empty()
            || (self.is_fullscreen && matches!(self.active_view, ActiveView::Session(_)))
        {
            return;
        }
        let ctx = ui.ctx().clone();

        egui::Panel::top("rustop_top_bar")
            .exact_size(32.0)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    let on_launcher = self.active_view == ActiveView::Launcher;
                    if ui
                        .selectable_label(on_launcher, RichText::new("+ Connect").strong())
                        .clicked()
                    {
                        self.active_view = ActiveView::Launcher;
                    }

                    let mut to_close: Option<Uuid> = None;
                    let mut to_select: Option<Uuid> = None;

                    for s in &self.sessions {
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
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("●").color(dot_col).size(10.0));
                            if ui.selectable_label(active, &s.title).clicked() {
                                to_select = Some(s.id);
                            }
                            if ui.small_button("×").clicked() {
                                to_close = Some(s.id);
                            }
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
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        // 1. Interactive Certificate Trust Modal (1:1 mstsc "Warn me" + SHA-256 TOFU)
        if let Some(prompt) = self.active_cert_prompt.take() {
            let mut decision: Option<CertTrustDecision> = None;
            let mitm_changed = prompt.previous_fingerprint.is_some();

            egui::Window::new(if mitm_changed {
                "WARNING: Remote Certificate Changed!"
            } else {
                "Remote Desktop Connection — Certificate"
            })
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_max_width(430.0);
                if mitm_changed {
                    Frame::new()
                        .fill(Color32::from_rgb(165, 35, 35))
                        .corner_radius(4.0)
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(
                                    "The server certificate does NOT match the previously trusted fingerprint.",
                                )
                                .color(Color32::WHITE)
                                .strong(),
                            );
                        });
                    ui.add_space(6.0);
                } else {
                    ui.label(
                        "The identity of the remote computer cannot be verified. Do you want to connect anyway?",
                    );
                    ui.add_space(6.0);
                }

                egui::Grid::new("cert_info_grid")
                    .num_columns(2)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Computer:").strong());
                        ui.monospace(&prompt.info.endpoint);
                        ui.end_row();
                        ui.label(RichText::new("Subject:").strong());
                        ui.label(&prompt.info.subject);
                        ui.end_row();
                        ui.label(RichText::new("Issuer:").strong());
                        ui.label(&prompt.info.issuer);
                        ui.end_row();
                        ui.label(RichText::new("SHA-256:").strong());
                        ui.monospace(RichText::new(&prompt.info.fingerprint_sha256).size(10.5));
                        ui.end_row();
                    });

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("No").clicked() {
                        decision = Some(CertTrustDecision::Reject);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Trust Always").clicked() {
                            decision = Some(CertTrustDecision::TrustAlways);
                        }
                        if ui.button("Yes (Once)").clicked() {
                            decision = Some(CertTrustDecision::TrustOnce);
                        }
                    });
                });
            });

            if let Some(dec) = decision {
                let _ = prompt.responder.send(dec);
            } else {
                self.active_cert_prompt = Some(prompt);
            }
        }

        // 2. Interactive Credential Prompt Modal (classic Windows Security prompt)
        if let Some(mut cred_prompt) = self.pending_cred_prompt.take() {
            let mut submit = false;
            let mut cancel = false;

            egui::Window::new("Enter your credentials")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_width(330.0);
                    ui.label(format!(
                        "Connecting to {}",
                        cred_prompt.profile.general.display_address()
                    ));
                    ui.add_space(6.0);

                    egui::Grid::new("cred_prompt_grid")
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("User name:");
                            ui.add(
                                egui::TextEdit::singleline(&mut cred_prompt.username)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();

                            ui.label("Password:");
                            let pw_resp = ui.add(
                                egui::TextEdit::singleline(&mut cred_prompt.password)
                                    .password(true)
                                    .desired_width(f32::INFINITY),
                            );
                            if pw_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                submit = true;
                            }
                            ui.end_row();

                            if cred_prompt.needs_gateway_password {
                                ui.label("Gateway pass:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut cred_prompt.gateway_password)
                                        .password(true)
                                        .desired_width(f32::INFINITY),
                                );
                                ui.end_row();
                            }
                        });

                    if !self.public_mode {
                        ui.add_space(4.0);
                        ui.checkbox(&mut cred_prompt.save_to_keyring, "Remember me");
                    }

                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("OK").clicked() {
                                submit = true;
                            }
                        });
                    });
                });

            if submit {
                let mut profile = cred_prompt.profile;
                profile.general.username = cred_prompt.username;
                profile.general.domain = cred_prompt.domain;
                if cred_prompt.save_to_keyring && !self.public_mode {
                    let _ = CredentialStore::set_rdp_password(profile.id, &cred_prompt.password);
                    if !cred_prompt.gateway_password.is_empty() {
                        let _ = CredentialStore::set_gateway_password(
                            profile.id,
                            &cred_prompt.gateway_password,
                        );
                    }
                    if self.launcher.draft.id == profile.id {
                        self.launcher.password_input = cred_prompt.password.clone();
                        self.launcher.password_loaded_from_keyring = true;
                    }
                }
                self.spawn_session(
                    ctx,
                    profile,
                    SessionCredentials {
                        rdp_password: cred_prompt.password,
                        gateway_password: cred_prompt.gateway_password,
                    },
                );
            } else if !cancel {
                self.pending_cred_prompt = Some(cred_prompt);
            }
        }

        // 3. Trusted Certificates Manager Modal
        if self.show_trusted_certs_modal {
            let mut open = true;
            egui::Window::new("Trusted Server Certificates")
                .open(&mut open)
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
                                            .inner_margin(egui::Margin::same(6))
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
                        let _ = guard.save_default();
                    }
                });
            if !open {
                self.show_trusted_certs_modal = false;
            }
        }

        // 4. Clean Help & Preferences Modal (Theme switch + Shortcuts + Trusted Certs)
        if self.show_help_modal {
            let mut open = true;
            egui::Window::new("Rustop Help")
                .open(&mut open)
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
                    ui.label(RichText::new("Shortcuts").strong());
                    ui.label("• Enter: Connect");
                    ui.label("• Ctrl+Alt+Enter: Toggle Full Screen");
                    ui.label("• Keys ▾ bar: Send Ctrl+Alt+Del, Win, Alt+Tab");
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("CLI: rustop /v:host[:port] /f /w:W /h:H /admin [file.rdp]")
                            .small()
                            .weak(),
                    );
                    ui.add_space(8.0);
                    if ui.button("Manage Trusted Certificates...").clicked() {
                        self.show_trusted_certs_modal = true;
                    }
                });
            if !open {
                self.show_help_modal = false;
            }
        }
    }
}

impl eframe::App for RustopApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        while let Ok(res) = self.ping_rx.try_recv() {
            self.launcher.ping_status = Some(res);
        }

        if self.active_cert_prompt.is_none()
            && let Ok(prompt) = self.cert_prompt_rx.try_recv()
        {
            self.active_cert_prompt = Some(prompt);
        }

        if self.startup_auto_connect {
            self.startup_auto_connect = false;
            let profile = self.launcher.draft.clone();
            let pw = self.launcher.password_input.clone();
            let gw_pw = self.launcher.gateway_password_input.clone();
            self.initiate_connect(&ctx, profile, pw, gw_pw);
        }

        self.render_top_tab_bar(ui);

        match self.active_view {
            ActiveView::Launcher => {
                let actions = self.launcher.show(ui, &mut self.store);
                self.handle_launcher_actions(&ctx, actions);
            }
            ActiveView::Session(sid) => {
                let mut viewer_actions = Vec::new();
                if let Some(session) = self.sessions.iter_mut().find(|s| s.id == sid) {
                    viewer_actions = show_session_viewer(
                        ui,
                        session,
                        self.is_fullscreen,
                        &mut self.show_diagnostics,
                    );
                } else {
                    self.active_view = ActiveView::Launcher;
                }

                for act in viewer_actions {
                    match act {
                        ViewerAction::ToggleFullscreen => {
                            self.is_fullscreen = !self.is_fullscreen;
                            ctx.send_viewport_cmd(ViewportCommand::Fullscreen(self.is_fullscreen));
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
                                self.initiate_connect(&ctx, profile, pw, gw_pw);
                            }
                        }
                        ViewerAction::BackToLauncher => {
                            self.active_view = ActiveView::Launcher;
                            if self.is_fullscreen {
                                self.is_fullscreen = false;
                                ctx.send_viewport_cmd(ViewportCommand::Fullscreen(false));
                            }
                        }
                        ViewerAction::SaveScreenshot => {
                            if let Some(session) = self.sessions.iter().find(|s| s.id == sid) {
                                let filename = format!(
                                    "rustop_{}_{}.png",
                                    session.title.replace(
                                        ['/', '\\', ':', '*', '?', '"', '<', '>', '|'],
                                        "_"
                                    ),
                                    chrono::Local::now().format("%Y%m%d_%H%M%S")
                                );
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("PNG Image", &["png"])
                                    .set_file_name(&filename)
                                    .save_file()
                                    && let Err(err) = session.save_screenshot(&path)
                                {
                                    self.launcher.status_banner =
                                        Some((false, format!("Screenshot failed: {err}")));
                                }
                            }
                        }
                    }
                }
            }
        }

        self.render_modals(&ctx);
    }

    fn on_exit(&mut self) {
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
