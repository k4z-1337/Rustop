use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::Local;
use ironrdp::client::config::{
    AudioQualityMode, ClipboardType, Config, ConfigBuilder, Destination, DriveRedirection,
    RemoteGuardMode, TransportKind,
};
use ironrdp::client::output_channel::output_channel;
use ironrdp::client::rdp::{
    AutoReconnectDecision, RdpClient, RdpInputEvent, RdpInputSender, RdpOutputEvent,
};
#[cfg(any(windows, target_os = "macos"))]
use ironrdp::cliprdr::backend::{ClipboardMessage, ClipboardMessageProxy};
use ironrdp::graphics::pointer::DecodedPointer;
use ironrdp::input::{Database, MouseButton, MousePosition, Operation, WheelRotations};
use ironrdp::pdu::gcc::ConnectionType;
use ironrdp::pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp::pdu::rdp::client_info::PerformanceFlags;
use ironrdp_tls::CertificateValidation;
use tokio::sync::oneshot;
#[cfg(any(windows, target_os = "macos"))]
use tracing::warn;
use tracing::{debug, error, info};
use uuid::Uuid;

use crate::certs::{CertificateInfo, TrustedCertStore};
use crate::keymap::{HeldModifiers, text_to_rdp_keystrokes};
use crate::profile::{
    AudioPlaybackSetting, AudioQualitySetting, ConnectionProfile, ConnectionSpeed,
    DriveRedirectMode, GatewayMode, ProfileStore, RemoteGuardSetting, ScalingMode, ServerAuthLevel,
};
use crate::recorder::{FinishedRecording, SessionRecorder};
use crate::snippets::{MacroStep, parse_macro_steps};
use crate::ssh_tunnel::{LocalSshTunnel, SshJumpSecrets};
use crate::wireguard::{LocalWireGuardTunnel, WireGuardSecrets};

/// Runtime credentials supplied for a single session (never persisted in profiles).
#[derive(Debug, Clone, Default)]
pub struct SessionCredentials {
    pub rdp_password: String,
    pub gateway_password: String,
    pub wireguard_secrets: WireGuardSecrets,
    pub ssh_secrets: SshJumpSecrets,
}

/// Admin PowerShell one-liner that enables RDP microphone redirection on Windows Server
/// (2019/2022/2025) and ensures Windows Audio services are running.
pub const REMOTE_MIC_FIX_POWERSHELL: &str = r#"Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name fDisableAudioCapture -Value 0 -Type DWord; New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name fDisableAudioCapture -Value 0 -Type DWord; Set-Service Audiosrv -StartupType Automatic; Start-Service Audiosrv; Set-Service AudioEndpointBuilder -StartupType Automatic; Start-Service AudioEndpointBuilder; gpupdate /force; Write-Host 'Microphone redirection enabled! Now click Reconnect with Mic in Rustop.' -ForegroundColor Green"#;

/// Hardware-keystroke macro that opens an elevated PowerShell prompt on the remote Windows host
/// and runs `REMOTE_MIC_FIX_POWERSHELL` cleanly (user-triggered via the Mic Setup modal).
pub fn remote_mic_fix_macro() -> String {
    // Pass as Base64-encoded UTF-16LE `-EncodedCommand` so quotes/escaping never break over Win+R!
    use base64::Engine as _;
    let utf16_bytes: Vec<u8> = REMOTE_MIC_FIX_POWERSHELL
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16_bytes);
    format!(
        "{{WIN+R}}{{WAIT:450}}powershell -NoProfile -Command \"Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-EncodedCommand','{encoded}'\"{{ENTER}}"
    )
}

/// Hardware-keystroke macro opening Windows Sound Settings on the remote host to inspect `Remote Audio`.
pub const REMOTE_OPEN_SOUND_SETTINGS_MACRO: &str = "{WIN+R}{WAIT:400}ms-settings:sound{ENTER}";

/// Live wire-level & local-device status of RDP microphone passthrough (`MS-RDPEAI` / `AUDIO_INPUT`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum MicChannelStatus {
    /// Microphone passthrough is disabled for this session.
    #[default]
    Disabled,
    /// Enabled, but no local microphone was found on this computer.
    NoLocalMic,
    /// Requested in the RDP handshake (`ClientInfoFlags::AUDIO_CAPTURE`), waiting for remote Windows to open `AUDIO_INPUT`.
    Requested,
    /// Remote Windows opened `AUDIO_INPUT` and negotiated audio formats (`Remote Audio` mic ready!).
    Negotiated,
    /// Remote Windows is actively capturing live audio from your local microphone.
    Capturing,
    /// Remote or local capture reported an error.
    Error(String),
}

impl MicChannelStatus {
    pub fn is_confirmed_active(&self) -> bool {
        matches!(self, Self::Negotiated | Self::Capturing)
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Disabled => "Mic: Off",
            Self::NoLocalMic => "No Local Mic",
            Self::Requested => "Mic: Waiting",
            Self::Negotiated => "Mic: Ready",
            Self::Capturing => "Mic: Live",
            Self::Error(_) => "Mic: Error",
        }
    }
}

static AUDIO_MONITOR_REGISTRY: OnceLock<Mutex<HashMap<Uuid, Arc<Mutex<SessionSharedState>>>>> =
    OnceLock::new();

fn audio_monitor_registry() -> &'static Mutex<HashMap<Uuid, Arc<Mutex<SessionSharedState>>>> {
    AUDIO_MONITOR_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_audio_monitor(session_id: Uuid, shared: Arc<Mutex<SessionSharedState>>) {
    if let Ok(mut reg) = audio_monitor_registry().lock() {
        reg.insert(session_id, shared);
    }
}

fn unregister_audio_monitor(session_id: Uuid) {
    if let Ok(mut reg) = audio_monitor_registry().lock() {
        reg.remove(&session_id);
    }
}

/// Classifies tracing log messages from `ironrdp_rdpeai::client` and `ironrdp_rdpsnd_native::capture`
/// into live `MicChannelStatus` transitions.
pub fn classify_rdpeai_trace(target: &str, message: &str) -> Option<MicChannelStatus> {
    if target.starts_with("ironrdp_rdpeai") {
        if message.contains("AUDIO_INPUT capture opened") {
            return Some(MicChannelStatus::Capturing);
        }
        if message.contains("AUDIO_INPUT formats negotiated")
            || message.contains("AUDIO_INPUT version negotiated")
        {
            return Some(MicChannelStatus::Negotiated);
        }
        if message.contains("AUDIO_INPUT capture open failed")
            || message.contains("No common AUDIO_INPUT formats")
        {
            return Some(MicChannelStatus::Error(message.to_owned()));
        }
    } else if target.starts_with("ironrdp_rdpsnd_native::capture")
        && (message.contains("Failed to start capture")
            || message.contains("Audio stream failed")
            || message.contains("No audio input device"))
    {
        return Some(MicChannelStatus::Error(message.to_owned()));
    }
    None
}

struct MessageVisitor {
    message: String,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_owned();
        }
    }
}

/// Lightweight `tracing_subscriber::Layer` that listens to `ironrdp_rdpeai` and
/// `ironrdp_rdpsnd_native::capture` wire events and updates the corresponding live session's
/// `mic_status` in real time.
pub struct AudioInputMonitorLayer;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for AudioInputMonitorLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let target = event.metadata().target();
        if !target.starts_with("ironrdp_rdpeai")
            && !target.starts_with("ironrdp_rdpsnd_native::capture")
        {
            return;
        }
        let mut visitor = MessageVisitor {
            message: String::new(),
        };
        event.record(&mut visitor);
        let Some(new_status) = classify_rdpeai_trace(target, &visitor.message) else {
            return;
        };

        // Match exact session via our dedicated RDP thread name (`rustop-rdp-<uuid>`)
        let cur_thread = std::thread::current();
        let thread_sid = cur_thread
            .name()
            .and_then(|n| n.strip_prefix("rustop-rdp-"))
            .and_then(|s| Uuid::parse_str(s).ok());

        let targets: Vec<Arc<Mutex<SessionSharedState>>> = {
            let Ok(reg) = audio_monitor_registry().lock() else {
                return;
            };
            if let Some(sid) = thread_sid {
                reg.get(&sid).cloned().into_iter().collect()
            } else {
                // Capture worker thread (spawned by cpal): update active sessions with mic enabled
                reg.values().cloned().collect()
            }
        };

        for shared in targets {
            if let Ok(mut st) = shared.lock() {
                if st.mic_status == MicChannelStatus::Disabled {
                    continue;
                }
                if st.mic_status != new_status {
                    match &new_status {
                        MicChannelStatus::Negotiated => {
                            st.push_log(
                                "Remote Windows negotiated AUDIO_INPUT microphone channel (Remote Audio ready)",
                            );
                        }
                        MicChannelStatus::Capturing => {
                            st.push_log("Remote Windows opened live microphone capture stream");
                        }
                        MicChannelStatus::Error(err) => {
                            st.push_log(format!("Microphone channel error: {err}"));
                        }
                        _ => {}
                    }
                    st.mic_status = new_status.clone();
                }
            }
        }
    }
}

/// Returns a `tracing` layer pre-filtered to `ironrdp_rdpeai` and `ironrdp_rdpsnd_native::capture`
/// so console logs stay quiet while live microphone wire status stays 100% accurate.
pub fn audio_input_monitor_layer<S>()
-> tracing_subscriber::filter::Filtered<AudioInputMonitorLayer, tracing_subscriber::EnvFilter, S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    use tracing_subscriber::Layer as _;
    let filter = tracing_subscriber::EnvFilter::new(
        "off,ironrdp_rdpeai=debug,ironrdp_rdpsnd_native::capture=debug",
    );
    AudioInputMonitorLayer.with_filter(filter)
}

/// Enumerates local OS microphones (`inputs`) and speakers (`outputs`) available for RDP audio passthrough.
pub fn list_local_audio_devices() -> (Vec<String>, Vec<String>) {
    #[cfg(feature = "sound")]
    {
        use ironrdp::client::audio::{Direction, list_devices};
        let mut inputs = Vec::new();
        for dev in list_devices(Direction::Input) {
            let name = dev.name.trim();
            if !name.is_empty() && !inputs.iter().any(|x: &String| x == name) {
                inputs.push(name.to_owned());
            }
        }
        let mut outputs = Vec::new();
        for dev in list_devices(Direction::Output) {
            let name = dev.name.trim();
            if !name.is_empty() && !outputs.iter().any(|x: &String| x == name) {
                outputs.push(name.to_owned());
            }
        }
        (inputs, outputs)
    }
    #[cfg(not(feature = "sound"))]
    {
        (Vec::new(), Vec::new())
    }
}

/// Decision returned by the user in the interactive Certificate Trust modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertTrustDecision {
    Reject,
    TrustOnce,
    TrustAlways,
}

/// Interactive certificate verification request sent from the TLS handshake to the UI.
pub struct CertTrustPrompt {
    pub session_id: Uuid,
    pub info: CertificateInfo,
    /// Present if this endpoint previously had a *different* pinned fingerprint (possible MITM!).
    pub previous_fingerprint: Option<String>,
    pub responder: std::sync::mpsc::SyncSender<CertTrustDecision>,
}

/// Live connection lifecycle state displayed in session tabs & overlays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Connecting,
    Authenticating,
    Connected,
    Reconnecting { attempt: u32, max_attempts: u32 },
    Disconnected(String),
    Failed(String),
}

impl SessionState {
    pub fn is_live(&self) -> bool {
        matches!(
            self,
            Self::Connecting | Self::Authenticating | Self::Connected | Self::Reconnecting { .. }
        )
    }

    pub fn label(&self) -> String {
        match self {
            Self::Connecting => "Connecting...".to_owned(),
            Self::Authenticating => "Authenticating...".to_owned(),
            Self::Connected => "Connected".to_owned(),
            Self::Reconnecting {
                attempt,
                max_attempts,
            } => format!("Reconnecting ({attempt}/{max_attempts})..."),
            Self::Disconnected(reason) => format!("Disconnected: {reason}"),
            Self::Failed(err) => format!("Failed: {err}"),
        }
    }
}

/// Remote cursor state reported by the RDP server.
#[derive(Debug, Clone)]
pub enum RemotePointer {
    Default,
    Hidden,
    Bitmap(Arc<DecodedPointer>),
}

/// Cached client-side hardware cursor ready for zero-allocation `egui::Context::set_cursor_image`.
/// Reusing the same `CustomCursorImage` keeps `Arc::as_ptr(&rgba)` identical across frames so
/// `egui-winit` reuses the native OS hardware cursor without recreating it.
#[derive(Clone, Default)]
pub enum CachedCursorState {
    #[default]
    Default,
    Hidden,
    Custom(egui::CustomCursorImage),
}

/// Converts an IronRDP `DecodedPointer` (non-premultiplied RGBA8 from `PointerBitmapTarget::Accelerated`)
/// into an `egui::CustomCursorImage` suitable for native OS hardware cursors.
/// Returns `None` for invisible (`0x0`) or malformed pointer bitmaps.
pub fn decoded_pointer_to_cursor_image(ptr: &DecodedPointer) -> Option<egui::CustomCursorImage> {
    let w = ptr.width;
    let h = ptr.height;
    if w == 0 || h == 0 || w > 2048 || h > 2048 {
        return None;
    }
    let expected_len = usize::from(w) * usize::from(h) * 4;
    if ptr.bitmap_data.len() != expected_len {
        return None;
    }
    Some(egui::CustomCursorImage {
        rgba: Arc::from(ptr.bitmap_data.as_slice()),
        size: [w, h],
        hotspot: [ptr.hotspot_x.min(w - 1), ptr.hotspot_y.min(h - 1)],
    })
}

/// Live session telemetry (network quality, security flags, FPS, resolution).
#[derive(Debug, Clone, Default)]
pub struct SessionTelemetry {
    pub tls_active: bool,
    pub kerberos_active: bool,
    pub nla_requested: bool,
    pub base_rtt_ms: Option<u32>,
    pub average_rtt_ms: Option<u32>,
    pub bandwidth_kbps: Option<u32>,
    pub frames_received: u64,
    pub fps: f32,
    pub remote_session_id: Option<u32>,
    pub last_server_status: Option<String>,
}

/// Shared state updated by the background RDP task and read by the GUI renderer.
pub struct SessionSharedState {
    pub state: SessionState,
    /// True once this session reached `SessionState::Connected` at least once.
    pub was_connected: bool,
    /// True when the session terminated unexpectedly (network drop / WireGuard failure)
    /// rather than a clean user logoff or explicit disconnect.
    pub unexpected_disconnect: bool,
    pub width: u16,
    pub height: u16,
    /// Tightly packed RGBA8 (`width * height * 4` bytes) ready for GPU texture upload.
    pub rgba: Vec<u8>,
    pub frame_generation: u64,
    pub pointer: RemotePointer,
    pub pointer_generation: u64,
    pub telemetry: SessionTelemetry,
    pub mic_status: MicChannelStatus,
    pub local_mic_name: Option<String>,
    pub connected_at: Option<Instant>,
    pub logs: VecDeque<String>,
    pub pending_reconnect: Option<oneshot::Sender<AutoReconnectDecision>>,
}

impl SessionSharedState {
    fn new(width: u16, height: u16, nla_requested: bool) -> Self {
        let len = usize::from(width) * usize::from(height) * 4;
        Self {
            state: SessionState::Connecting,
            was_connected: false,
            unexpected_disconnect: false,
            width,
            height,
            rgba: vec![0u8; len],
            frame_generation: 0,
            pointer: RemotePointer::Default,
            pointer_generation: 0,
            telemetry: SessionTelemetry {
                nla_requested,
                ..Default::default()
            },
            mic_status: MicChannelStatus::Disabled,
            local_mic_name: None,
            connected_at: None,
            logs: VecDeque::with_capacity(120),
            pending_reconnect: None,
        }
    }

    pub fn push_log(&mut self, msg: impl Into<String>) {
        if self.logs.len() >= 120 {
            self.logs.pop_front();
        }
        let ts = Local::now().format("%H:%M:%S");
        self.logs.push_back(format!("[{ts}] {}", msg.into()));
    }

    fn apply_full_image(&mut self, width: u16, height: u16, pixels: &[u32]) {
        let expected = usize::from(width) * usize::from(height);
        if pixels.len() < expected {
            return;
        }
        self.width = width;
        self.height = height;
        self.rgba.resize(expected * 4, 255);
        for (dst, &px) in self
            .rgba
            .chunks_exact_mut(4)
            .zip(pixels.iter().take(expected))
        {
            dst[0] = ((px >> 16) & 0xFF) as u8;
            dst[1] = ((px >> 8) & 0xFF) as u8;
            dst[2] = (px & 0xFF) as u8;
            dst[3] = 255;
        }
        self.frame_generation = self.frame_generation.wrapping_add(1);
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_desktop_update(
        &mut self,
        full_width: u16,
        full_height: u16,
        left: u16,
        top: u16,
        right: u16,
        bottom: u16,
        pixels: &[u32],
    ) {
        let full_len = usize::from(full_width) * usize::from(full_height) * 4;
        if self.width != full_width || self.height != full_height || self.rgba.len() != full_len {
            self.width = full_width;
            self.height = full_height;
            self.rgba.clear();
            self.rgba.resize(full_len, 255);
        }

        let reg_w = usize::from(right.saturating_sub(left)) + 1;
        let reg_h = usize::from(bottom.saturating_sub(top)) + 1;
        if pixels.len() < reg_w * reg_h {
            return;
        }
        let full_w = usize::from(full_width);
        let left_u = usize::from(left);
        let top_u = usize::from(top);

        for row in 0..reg_h {
            let dst_row = top_u + row;
            if dst_row >= usize::from(full_height) {
                break;
            }
            let src_start = row * reg_w;
            let dst_start = (dst_row * full_w + left_u) * 4;
            let copy_cols = reg_w.min(full_w.saturating_sub(left_u));
            for col in 0..copy_cols {
                let px = pixels[src_start + col];
                let idx = dst_start + col * 4;
                self.rgba[idx] = ((px >> 16) & 0xFF) as u8;
                self.rgba[idx + 1] = ((px >> 8) & 0xFF) as u8;
                self.rgba[idx + 2] = (px & 0xFF) as u8;
                self.rgba[idx + 3] = 255;
            }
        }
        self.frame_generation = self.frame_generation.wrapping_add(1);
    }
}

/// Bridges native OS clipboard events into `RdpInputSender`.
#[cfg(any(windows, target_os = "macos"))]
#[derive(Clone, Debug)]
struct RustopClipboardProxy {
    tx: RdpInputSender,
}

#[cfg(any(windows, target_os = "macos"))]
impl ClipboardMessageProxy for RustopClipboardProxy {
    fn send_clipboard_message(&self, message: ClipboardMessage) {
        if self.tx.send_clipboard(message).is_err() {
            debug!("Clipboard message dropped because RDP session is closed");
        }
    }
}

/// Builds a complete `ironrdp::client::config::Config` from a Rustop `ConnectionProfile`.
/// Exported publicly so both the live app and loopback integration tests share identical logic.
pub fn build_ironrdp_config(
    profile: &ConnectionProfile,
    creds: &SessionCredentials,
    session_id: Uuid,
    trusted_certs: Arc<Mutex<TrustedCertStore>>,
    cert_prompt_tx: Option<std::sync::mpsc::Sender<CertTrustPrompt>>,
    repaint_cb: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<Config> {
    build_ironrdp_config_with_connect_override(
        profile,
        creds,
        session_id,
        trusted_certs,
        cert_prompt_tx,
        repaint_cb,
        None,
    )
}

/// Builds an IronRDP `Config`, optionally dialing a local loopback proxy tunnel address
/// while still validating and pinning TLS certificates against the real remote target endpoint.
pub fn build_ironrdp_config_with_connect_override(
    profile: &ConnectionProfile,
    creds: &SessionCredentials,
    session_id: Uuid,
    trusted_certs: Arc<Mutex<TrustedCertStore>>,
    cert_prompt_tx: Option<std::sync::mpsc::Sender<CertTrustPrompt>>,
    repaint_cb: Option<Arc<dyn Fn() + Send + Sync>>,
    connect_override: Option<std::net::SocketAddr>,
) -> Result<Config> {
    let (host, port) = profile.general.resolved_host_port();
    if host.is_empty() {
        bail!("Computer address cannot be empty");
    }
    let real_endpoint = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let (username, domain) = profile.general.resolved_user_domain();
    let effective_username = if username.is_empty() {
        whoami::username().unwrap_or_else(|_| "User".to_owned())
    } else {
        username
    };

    let (width, height) = profile.display.sanitized_dimensions();
    let client_name = whoami::hostname()
        .unwrap_or_else(|_| "RUSTOP".to_owned())
        .chars()
        .take(15)
        .collect::<String>();

    let platform = if cfg!(target_os = "windows") {
        MajorPlatformType::WINDOWS
    } else if cfg!(target_os = "macos") {
        MajorPlatformType::MACINTOSH
    } else {
        MajorPlatformType::UNIX
    };

    // IronRDP negotiates 16-bit or 32-bit color depth on the wire (upgrade 15->16 and 24->32 cleanly).
    let negotiated_color_depth = match profile.display.color_depth.bits() {
        15 | 16 => 16,
        _ => 32,
    };

    let dial_destination = match connect_override {
        Some(tunnel_addr) => {
            Destination::from_parts(tunnel_addr.ip().to_string(), tunnel_addr.port())
        }
        None => Destination::from_parts(host.clone(), port),
    };

    let mut builder = ConfigBuilder::new()
        .with_destination(dial_destination)
        .with_username(effective_username.clone())
        .with_password(creds.rdp_password.clone())
        .with_client_name(client_name)
        .with_client_build(19045)
        .with_client_dir("C:\\Windows\\System32\\mstscax.dll")
        .with_platform(platform)
        .with_desktop_width(width)
        .with_desktop_height(height)
        .with_desktop_scale_factor(profile.display.scale_factor.clamp(100, 500))
        .with_color_depth(negotiated_color_depth)
        .with_connection_type(map_connection_type(profile.experience.connection_speed))
        .with_performance_flags(build_performance_flags(profile))
        .with_graphics_pipeline(profile.experience.enable_gfx)
        .with_compression(profile.experience.enable_compression)
        .with_tls(profile.advanced.enable_tls)
        .with_credssp(profile.advanced.enable_nla)
        .with_administrative_session(profile.advanced.admin_session)
        .with_restricted_admin(profile.advanced.restricted_admin)
        .with_remote_guard_mode(map_remote_guard(profile.advanced.remote_guard))
        .with_local_time_zone(true)
        .with_server_pointer(true)
        .with_connection_timeout(Duration::from_secs(
            profile.advanced.connection_timeout_secs.clamp(5, 300),
        ))
        .with_clipboard(if profile.local_resources.redirect_clipboard {
            ClipboardType::Enable
        } else {
            ClipboardType::Disable
        });

    if let Some(dom) = domain {
        builder = builder.with_domain(dom);
    }

    // Persistent EGFX bitmap cache (classic mstsc.exe Experience setting)
    if profile.experience.persistent_bitmap_caching {
        let cache_dir = ProfileStore::cache_dir();
        if std::fs::create_dir_all(&cache_dir).is_ok() {
            let safe_host: String = host
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            builder = builder.with_egfx_persistent_cache(Some(
                cache_dir.join(format!("egfx_{safe_host}_{port}.bin")),
            ));
        }
    }

    // Programs / Alternate Shell
    if !profile.advanced.alternate_shell.trim().is_empty() {
        builder = builder.with_alternate_shell(profile.advanced.alternate_shell.trim());
    }
    if !profile.advanced.shell_working_dir.trim().is_empty() {
        builder = builder.with_work_dir(profile.advanced.shell_working_dir.trim());
    }
    if !profile.advanced.load_balance_info.trim().is_empty() {
        builder = builder.with_load_balance_info(profile.advanced.load_balance_info.trim());
    }

    // Hyper-V VMConnect
    #[cfg(feature = "vmconnect")]
    if !profile.advanced.vm_id.trim().is_empty() {
        builder = builder.with_vmconnect(profile.advanced.vm_id.trim());
    }

    // Audio playback, microphone passthrough (MS-RDPEAI), device selection & multi-device RDPAUDIO endpoints
    #[cfg(feature = "sound")]
    {
        let audio_mode = match profile.local_resources.audio_playback {
            AudioPlaybackSetting::PlayOnThisComputer => ironrdp_cfg::AudioMode::RedirectToClient,
            AudioPlaybackSetting::PlayOnRemoteComputer => ironrdp_cfg::AudioMode::PlayOnServer,
            AudioPlaybackSetting::DoNotPlay => ironrdp_cfg::AudioMode::Disabled,
        };
        let quality = match profile.local_resources.audio_quality {
            AudioQualitySetting::Dynamic => AudioQualityMode::Dynamic,
            AudioQualitySetting::Medium => AudioQualityMode::Medium,
            AudioQualitySetting::High => AudioQualityMode::High,
        };
        let playback_here =
            profile.local_resources.audio_playback == AudioPlaybackSetting::PlayOnThisComputer;
        let mic_enabled = profile.local_resources.audio_recording;
        let in_dev = profile.local_resources.audio_input_device.trim();
        let out_dev = profile.local_resources.audio_output_device.trim();
        let multi_endpoints = profile.local_resources.experimental_multi_audio_endpoints
            && (playback_here || mic_enabled);

        builder = builder
            .with_audio_mode(audio_mode)
            .with_audio_quality_mode(quality)
            .with_sound(playback_here)
            .with_audio_capture(mic_enabled)
            .with_audio_input_device((!in_dev.is_empty()).then(|| in_dev.to_owned()))
            .with_audio_output_device((!out_dev.is_empty()).then(|| out_dev.to_owned()))
            .with_audio_endpoint_redirection(multi_endpoints)
            .with_sync_server_default_audio_device(multi_endpoints);
    }

    // Device redirection (RDPDR)
    let rdpdr_needed = profile.local_resources.redirect_printers
        || profile.local_resources.redirect_smartcards
        || profile.local_resources.redirect_ports
        || profile.local_resources.redirect_drives_mode != DriveRedirectMode::None;
    builder = builder
        .with_rdpdr(rdpdr_needed)
        .with_printers(profile.local_resources.redirect_printers)
        .with_ports(profile.local_resources.redirect_ports)
        .with_smartcard(profile.local_resources.redirect_smartcards);

    match profile.local_resources.redirect_drives_mode {
        DriveRedirectMode::None => {}
        DriveRedirectMode::AllLocalDrives => {
            builder = builder.with_drive_redirection(DriveRedirection::all());
        }
        DriveRedirectMode::DynamicDrives => {
            builder =
                builder.with_drive_redirection(DriveRedirection::default().with_dynamic(true));
        }
        DriveRedirectMode::CustomFolders => {}
    }

    // RD Gateway (MS-TSGU / MS-RPCH)
    #[cfg(feature = "gateway")]
    if profile.advanced.gateway.mode != GatewayMode::DoNotUse
        && !profile.advanced.gateway.hostname.trim().is_empty()
    {
        let gw_endpoint = normalize_gateway_endpoint(&profile.advanced.gateway.hostname);
        let prefer_direct = profile.advanced.gateway.bypass_local
            || profile.advanced.gateway.mode == GatewayMode::AutoDetect;
        let transport = if profile.advanced.gateway.use_rpch {
            TransportKind::GatewayRpch {
                endpoint: gw_endpoint,
                prefer_direct,
            }
        } else {
            TransportKind::Gateway {
                endpoint: gw_endpoint,
                prefer_direct,
            }
        };
        builder = builder.with_transport(transport);
        if profile.advanced.gateway.use_same_credentials {
            builder = builder
                .with_gateway_username(effective_username)
                .with_gateway_password(creds.rdp_password.clone());
        } else {
            let gw_user = if profile.advanced.gateway.domain.trim().is_empty() {
                profile.advanced.gateway.username.trim().to_owned()
            } else {
                format!(
                    "{}\\{}",
                    profile.advanced.gateway.domain.trim(),
                    profile.advanced.gateway.username.trim()
                )
            };
            builder = builder
                .with_gateway_username(gw_user)
                .with_gateway_password(creds.gateway_password.clone());
        }
    }

    // Certificate validation policy (exact 1:1 mstsc.exe Server Authentication modes!)
    match profile.advanced.server_auth_level {
        ServerAuthLevel::ConnectWithoutWarning => {
            builder = builder.with_certificate_validation(
                CertificateValidation::DangerouslyAcceptInvalidCertificate,
            );
        }
        ServerAuthLevel::DoNotConnect => {
            builder = builder.with_certificate_validation(CertificateValidation::Strict);
        }
        ServerAuthLevel::WarnMe => {
            builder = builder.with_certificate_validation(CertificateValidation::Strict);
            let pinned_endpoint = real_endpoint.clone();
            let cert_callback: ironrdp_tls::CertificateValidationCallback =
                Arc::new(move |der: &[u8], _endpoint: &str, err_msg: &str| {
                    let info = CertificateInfo::from_der(der, &pinned_endpoint, err_msg);

                    // 1. Sync with disk (in case another Rustop window trusted it) & check TOFU pin
                    let prev_fp = {
                        let mut guard = trusted_certs.lock().unwrap_or_else(|e| e.into_inner());
                        guard.reload_merge();
                        if guard.is_trusted(&pinned_endpoint, &info.fingerprint_sha256) {
                            return true;
                        }
                        guard
                            .previous_fingerprint(&pinned_endpoint)
                            .map(str::to_owned)
                    };

                    // 2. Ask the user via the interactive Rustop Certificate Trust modal
                    let Some(prompt_tx) = &cert_prompt_tx else {
                        return false;
                    };
                    let (resp_tx, resp_rx) = std::sync::mpsc::sync_channel(1);
                    if prompt_tx
                        .send(CertTrustPrompt {
                            session_id,
                            info: info.clone(),
                            previous_fingerprint: prev_fp,
                            responder: resp_tx,
                        })
                        .is_err()
                    {
                        return false;
                    }
                    if let Some(wake) = &repaint_cb {
                        wake();
                    }

                    match resp_rx.recv() {
                        Ok(CertTrustDecision::TrustOnce) => true,
                        Ok(CertTrustDecision::TrustAlways) => {
                            let mut guard = trusted_certs.lock().unwrap_or_else(|e| e.into_inner());
                            guard.trust(&info);
                            if let Err(err) = guard.save_if_backed() {
                                error!(%err, "Failed to persist trusted server certificate");
                            }
                            true
                        }
                        _ => false,
                    }
                });
            builder = builder.with_certificate_validation_callback(cert_callback);
        }
    }

    builder
        .build()
        .context("failed to build IronRDP client configuration")
}

/// Splits an arbitrary signed `WHEEL_DELTA` rotation into wire-safe RDP `MousePdu` chunks
/// within `[-255, 255]` (MS-RDPBCGR 9-bit two's-complement wheel rotation mask).
pub fn split_wheel_units(mut wheel_units: i32) -> Vec<i16> {
    let mut chunks = Vec::new();
    while wheel_units != 0 {
        let chunk = wheel_units.clamp(-255, 255) as i16;
        chunks.push(chunk);
        wheel_units -= i32::from(chunk);
    }
    chunks
}

/// Classifies CredSSP/NTLM/Kerberos authentication errors into friendly classic `mstsc.exe`
/// messages so the UI can immediately re-prompt for credentials.
pub fn classify_auth_failure(raw_error: &str) -> Option<String> {
    let lower = raw_error.to_ascii_lowercase();
    if lower.contains("status_logon_failure") || lower.contains("0xc000006d") {
        Some(
            "Your credentials did not work. Check your username and password and try again."
                .to_owned(),
        )
    } else if lower.contains("status_wrong_password") || lower.contains("0xc000006a") {
        Some("The password is incorrect. Please try again.".to_owned())
    } else if lower.contains("status_account_locked_out") || lower.contains("0xc0000234") {
        Some("Your account is locked out on the remote computer.".to_owned())
    } else if lower.contains("status_password_expired") || lower.contains("0xc0000071") {
        Some("Your password has expired and must be changed on the remote computer.".to_owned())
    } else if lower.contains("status_account_disabled") || lower.contains("0xc0000072") {
        Some("This account is currently disabled on the remote computer.".to_owned())
    } else if lower.contains("status_account_restriction") || lower.contains("0xc000006e") {
        Some("Account restriction prevented logon (e.g. blank password or user not in Remote Desktop Users).".to_owned())
    } else {
        None
    }
}

/// Live handle to an active or connecting RDP session managed inside a Rustop tab.
pub struct ActiveSession {
    pub id: Uuid,
    pub profile: ConnectionProfile,
    pub title: String,
    pub scaling_mode: ScalingMode,
    pub show_connection_bar: bool,
    pub pin_connection_bar: bool,
    /// Horizontal position of the top connection bar along the screen edge (`0.0` = left, `0.5` = center, `1.0` = right).
    pub bar_x_ratio: f32,
    /// Last measured logical width of the flat top connection bar for accurate horizontal dragging.
    pub bar_last_width: f32,
    /// Whether the connection bar is shrunk to compact mini mode.
    pub bar_collapsed: bool,
    /// Keeps the auto-hidden connection bar revealed briefly while interacting or hovering menus.
    pub bar_revealed: bool,
    /// Last primary click timestamp and position on the fullscreen connection bar for reliable
    /// Windows-style double-click-to-unmaximize detection anywhere on the bar.
    pub bar_last_click: Option<(Instant, egui::Pos2)>,
    /// Sub-unit scroll remainder accumulators for smooth precision-touchpad scrolling.
    pub scroll_rem_x: f32,
    pub scroll_rem_y: f32,
    pub clipboard_enabled: bool,
    pub input_sender: RdpInputSender,
    pub shared: Arc<Mutex<SessionSharedState>>,
    pub input_db: Database,
    pub modifiers_held: HeldModifiers,
    pub last_sent_resize: Option<(u16, u16, u32)>,
    pub pending_resize: Option<((u16, u16, u32), Instant)>,
    pub last_uploaded_gen: u64,
    pub texture: Option<egui::TextureHandle>,
    pub last_pointer_gen: u64,
    pub cached_cursor_state: CachedCursorState,
    /// True once the user explicitly clicked Disconnect/Close on this session.
    pub user_disconnected: bool,
    /// Number of session-level auto-reconnect attempts made after an unexpected drop.
    pub auto_reconnect_attempt: u32,
    /// Next scheduled instant for session-level WireGuard-aware auto-reconnect.
    pub auto_reconnect_next_at: Option<Instant>,
    /// True if the user clicked Cancel during an auto-reconnect countdown.
    pub auto_reconnect_cancelled: bool,
    /// Cancellation and live-status flags for asynchronous "Paste as Keystrokes" / Snippet jobs.
    typing_cancel: Arc<AtomicBool>,
    typing_active: Arc<AtomicBool>,
    /// Optional active pure-Rust streaming session clip recorder (`Ctrl+Alt+R`).
    pub recorder: Option<SessionRecorder>,
    _wg_tunnel: Option<LocalWireGuardTunnel>,
    _ssh_tunnel: Option<LocalSshTunnel>,
    #[cfg(windows)]
    _win_clipboard: Option<ironrdp_cliprdr_native::WinClipboard>,
    #[cfg(windows)]
    _drive_watcher: Option<ironrdp_rdpdr_native::LogicalDriveWatcher>,
    #[cfg(target_os = "macos")]
    mac_clipboard: Option<ironrdp_cliprdr_native::MacClipboard>,
}

impl ActiveSession {
    /// Launches a new background IronRDP session and returns its live `ActiveSession` handle.
    pub fn start(
        profile: ConnectionProfile,
        creds: SessionCredentials,
        rt_handle: &tokio::runtime::Handle,
        trusted_certs: Arc<Mutex<TrustedCertStore>>,
        cert_prompt_tx: std::sync::mpsc::Sender<CertTrustPrompt>,
        repaint_cb: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<Self> {
        let id = Uuid::new_v4();
        let (target_host, target_port) = profile.general.resolved_host_port();
        if target_host.is_empty() {
            bail!("Computer address cannot be empty");
        }

        // Start a per-session userspace WireGuard tunnel or SSH bastion jump tunnel when enabled.
        // Keep tunnel handshake timeout strictly shorter than IronRDP's X.224 timeout so errors
        // surface cleanly rather than as generic X.224 timeouts.
        let rdp_timeout_secs = profile.advanced.connection_timeout_secs.clamp(5, 300);
        let tunnel_timeout = Duration::from_secs(rdp_timeout_secs.saturating_sub(2).clamp(2, 12));
        let wg_tunnel = if profile.advanced.wireguard.is_active() {
            Some(LocalWireGuardTunnel::start(
                rt_handle,
                profile.advanced.wireguard.clone(),
                creds.wireguard_secrets.clone(),
                target_host.clone(),
                target_port,
                tunnel_timeout,
            )?)
        } else {
            None
        };
        let ssh_tunnel = if wg_tunnel.is_none() && profile.advanced.ssh_jump.is_active() {
            Some(LocalSshTunnel::start(
                rt_handle,
                profile.advanced.ssh_jump.clone(),
                creds.ssh_secrets.clone(),
                target_host.clone(),
                target_port,
                tunnel_timeout,
            )?)
        } else {
            None
        };
        let connect_override = wg_tunnel
            .as_ref()
            .map(LocalWireGuardTunnel::local_addr)
            .or_else(|| ssh_tunnel.as_ref().map(LocalSshTunnel::local_addr));
        let tunnel_error_slot: Option<(&'static str, Arc<Mutex<Option<String>>>)> = wg_tunnel
            .as_ref()
            .map(|t| ("WireGuard error", t.error_slot()))
            .or_else(|| {
                ssh_tunnel
                    .as_ref()
                    .map(|t| ("SSH tunnel error", t.error_slot()))
            });

        let config = build_ironrdp_config_with_connect_override(
            &profile,
            &creds,
            id,
            trusted_certs,
            Some(cert_prompt_tx),
            Some(Arc::clone(&repaint_cb)),
            connect_override,
        )?;

        let (width, height) = profile.display.sanitized_dimensions();
        let shared = Arc::new(Mutex::new(SessionSharedState::new(
            width,
            height,
            profile.advanced.enable_nla,
        )));

        // Pre-connect local microphone check & live AUDIO_INPUT wire monitor registration
        if profile.local_resources.audio_recording {
            let (local_mics, _) = list_local_audio_devices();
            let chosen = profile.local_resources.audio_input_device.trim();
            let matched_mic = if !chosen.is_empty() {
                local_mics
                    .iter()
                    .find(|m| m.eq_ignore_ascii_case(chosen))
                    .cloned()
                    .or_else(|| local_mics.first().cloned())
            } else {
                local_mics.first().cloned()
            };
            let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mic_name) = matched_mic {
                st.mic_status = MicChannelStatus::Requested;
                st.local_mic_name = Some(mic_name.clone());
                st.push_log(format!(
                    "Microphone passthrough requested (MS-RDPEAI AUDIO_INPUT) — local mic: '{mic_name}'"
                ));
            } else {
                st.mic_status = MicChannelStatus::NoLocalMic;
                st.local_mic_name = None;
                st.push_log(
                    "Microphone warning: Mic passthrough is ON, but no local microphone was found on this PC.",
                );
            }
            drop(st);
            register_audio_monitor(id, Arc::clone(&shared));
        }

        {
            let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
            if profile.advanced.wireguard.is_active() {
                st.push_log(format!(
                    "Connecting to {target_host}:{target_port} via WireGuard {} ({}x{}, {} bpp, NLA={}, Mic={})",
                    profile.advanced.wireguard.display_summary(),
                    width,
                    height,
                    profile.display.color_depth.bits(),
                    profile.advanced.enable_nla,
                    profile.local_resources.audio_recording
                ));
            } else if profile.advanced.ssh_jump.is_active() {
                st.push_log(format!(
                    "Connecting to {target_host}:{target_port} via SSH jump {} ({}x{}, {} bpp, NLA={}, Mic={})",
                    profile.advanced.ssh_jump.display_summary(),
                    width,
                    height,
                    profile.display.color_depth.bits(),
                    profile.advanced.enable_nla,
                    profile.local_resources.audio_recording
                ));
            } else {
                st.push_log(format!(
                    "Connecting to {target_host}:{target_port} ({}x{}, {} bpp, NLA={}, Mic={})",
                    width,
                    height,
                    profile.display.color_depth.bits(),
                    profile.advanced.enable_nla,
                    profile.local_resources.audio_recording
                ));
            }
        }

        let (output_tx, mut output_rx) = output_channel(64);
        let mut client = RdpClient::new(config, output_tx).with_desktop_updates();
        if profile.experience.auto_reconnect && profile.experience.auto_reconnect_max_attempts > 0 {
            client = client.with_auto_reconnect(profile.experience.auto_reconnect_max_attempts);
        }

        // Platform-native Clipboard integration
        #[cfg(windows)]
        let mut win_clipboard = None;
        #[cfg(windows)]
        if profile.local_resources.redirect_clipboard {
            match ironrdp_cliprdr_native::WinClipboard::with_file_transfer(
                RustopClipboardProxy {
                    tx: client.input_sender(),
                },
                true,
            ) {
                Ok(cb) => {
                    client = client.with_cliprdr_backend_factory(cb.backend_factory());
                    win_clipboard = Some(cb);
                }
                Err(err) => {
                    warn!(%err, "Windows clipboard initialization failed; continuing without clipboard");
                    let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                    st.push_log(format!("Clipboard warning: {err}"));
                }
            }
        }

        #[cfg(target_os = "macos")]
        let mut mac_clipboard = None;
        #[cfg(target_os = "macos")]
        if profile.local_resources.redirect_clipboard {
            match ironrdp_cliprdr_native::MacClipboard::new(RustopClipboardProxy {
                tx: client.input_sender(),
            }) {
                Ok(cb) => {
                    client = client.with_cliprdr_backend_factory(cb.backend_factory());
                    mac_clipboard = Some(cb);
                }
                Err(err) => {
                    warn!(%err, "macOS clipboard initialization failed; continuing without clipboard");
                }
            }
        }

        // Windows-native RDPDR (Drives, Custom Folders, Printers, Smartcards, Serial/Parallel Ports)
        #[cfg(windows)]
        let drive_watcher = {
            match attach_windows_rdpdr(&profile, client) {
                Ok((updated_client, watcher)) => {
                    client = updated_client;
                    watcher
                }
                Err(err) => {
                    warn!(%err, "Windows RDPDR attachment warning");
                    return Err(err);
                }
            }
        };

        let input_sender = client.input_sender();

        // Spawn output event consumer on Tokio runtime
        let shared_out = Arc::clone(&shared);
        let repaint_out = Arc::clone(&repaint_cb);
        rt_handle.spawn(async move {
            let mut fps_window_start = Instant::now();
            let mut fps_frame_count: u32 = 0;

            while let Some(event) = output_rx.recv().await {
                let mut should_repaint = true;
                match event {
                    RdpOutputEvent::Authentication {
                        certificate,
                        kerberos,
                    } => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.state = SessionState::Authenticating;
                        st.telemetry.tls_active = certificate;
                        st.telemetry.kerberos_active = kerberos;
                        st.push_log(format!(
                            "Authenticated (TLS={}, Kerberos={})",
                            certificate, kerberos
                        ));
                    }
                    RdpOutputEvent::Connected => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.state = SessionState::Connected;
                        st.was_connected = true;
                        st.unexpected_disconnect = false;
                        st.connected_at = Some(Instant::now());
                        st.pending_reconnect = None;
                        st.push_log("RDP session connected");
                        info!("RDP session connected");
                    }
                    RdpOutputEvent::LoginComplete => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.push_log("Windows logon complete");
                    }
                    RdpOutputEvent::RemoteSessionId(sid) => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.telemetry.remote_session_id = Some(sid);
                        st.push_log(format!("Remote session ID: {sid}"));
                    }
                    RdpOutputEvent::DesktopSize(size) => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.push_log(format!("Desktop resized to {}x{}", size.width, size.height));
                    }
                    RdpOutputEvent::Image {
                        buffer,
                        width,
                        height,
                    } => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.apply_full_image(width.get(), height.get(), &buffer);
                        update_fps(&mut st, &mut fps_window_start, &mut fps_frame_count);
                    }
                    RdpOutputEvent::DesktopUpdate(update) => {
                        let (buf, w, h, reg) = update.into_parts();
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.apply_desktop_update(
                            w.get(),
                            h.get(),
                            reg.left,
                            reg.top,
                            reg.right,
                            reg.bottom,
                            &buf,
                        );
                        update_fps(&mut st, &mut fps_window_start, &mut fps_frame_count);
                    }
                    RdpOutputEvent::PointerDefault => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.pointer = RemotePointer::Default;
                        st.pointer_generation = st.pointer_generation.wrapping_add(1);
                    }
                    RdpOutputEvent::PointerHidden => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.pointer = RemotePointer::Hidden;
                        st.pointer_generation = st.pointer_generation.wrapping_add(1);
                    }
                    RdpOutputEvent::PointerBitmap(ptr) => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.pointer = RemotePointer::Bitmap(ptr);
                        st.pointer_generation = st.pointer_generation.wrapping_add(1);
                    }
                    RdpOutputEvent::NetworkCharacteristics {
                        base_rtt_ms,
                        bandwidth_kbps,
                        average_rtt_ms,
                    } => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.telemetry.base_rtt_ms = base_rtt_ms;
                        st.telemetry.bandwidth_kbps = bandwidth_kbps;
                        st.telemetry.average_rtt_ms = Some(average_rtt_ms);
                    }
                    RdpOutputEvent::ServerStatus(status) => {
                        let desc = status.description().unwrap_or("Status update").to_owned();
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.telemetry.last_server_status = Some(desc.clone());
                        st.push_log(format!("Server status: {desc}"));
                    }
                    RdpOutputEvent::ServerRedirected { target } => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.push_log(format!("Server redirected connection to {target}"));
                    }
                    RdpOutputEvent::AutoReconnecting {
                        attempt,
                        maximum_attempts,
                        response,
                        ..
                    } => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.state = SessionState::Reconnecting {
                            attempt,
                            max_attempts: maximum_attempts,
                        };
                        st.push_log(format!(
                            "Connection lost — auto-reconnecting (attempt {attempt}/{maximum_attempts})..."
                        ));
                        // Automatically continue unless the user clicks Cancel on the overlay
                        // (wait briefly or immediately approve so reconnect is fast like mstsc.exe)
                        let _ = response.send(AutoReconnectDecision::Continue);
                    }
                    RdpOutputEvent::AutoReconnected => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.state = SessionState::Connected;
                        st.was_connected = true;
                        st.unexpected_disconnect = false;
                        st.push_log("Auto-reconnect succeeded");
                    }
                    RdpOutputEvent::LogonError(info) => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.push_log(format!("Logon notice: {info:?}"));
                    }
                    RdpOutputEvent::ConnectionFailure(err) => {
                        let tun_err = tunnel_error_slot.as_ref().and_then(|(prefix, slot)| {
                            slot.lock()
                                .ok()
                                .and_then(|g| g.clone())
                                .map(|m| format!("{prefix}: {m}"))
                        });
                        let msg = tun_err.unwrap_or_else(|| err.report().to_string());
                        error!(%msg, "RDP connection failure");
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        st.unexpected_disconnect = true;
                        st.state = SessionState::Failed(msg.clone());
                        st.push_log(format!("Connection failed: {msg}"));
                    }
                    RdpOutputEvent::Terminated(res) => {
                        let mut st = shared_out.lock().unwrap_or_else(|e| e.into_inner());
                        match res {
                            Ok(reason) => {
                                let msg = format!("{reason}");
                                st.unexpected_disconnect = false;
                                st.state = SessionState::Disconnected(msg.clone());
                                st.push_log(format!("Session ended: {msg}"));
                            }
                            Err(err) => {
                                let tun_err =
                                    tunnel_error_slot.as_ref().and_then(|(prefix, slot)| {
                                        slot.lock()
                                            .ok()
                                            .and_then(|g| g.clone())
                                            .map(|m| format!("{prefix}: {m}"))
                                    });
                                let msg = tun_err.unwrap_or_else(|| err.report().to_string());
                                st.unexpected_disconnect = true;
                                if !matches!(st.state, SessionState::Failed(_)) {
                                    st.state = SessionState::Disconnected(msg.clone());
                                }
                                st.push_log(format!("Session terminated: {msg}"));
                            }
                        }
                    }
                    _ => {
                        should_repaint = false;
                    }
                }
                if should_repaint {
                    repaint_out();
                }
            }
        });

        // Spawn IronRDP network driver on a dedicated lightweight thread with its own Tokio runtime
        // (RdpClient::run holds thread-local timers / platform state that are intentionally !Send).
        let shared_thread = Arc::clone(&shared);
        let repaint_thread = Arc::clone(&repaint_cb);
        std::thread::Builder::new()
            .name(format!("rustop-rdp-{id}"))
            .spawn(move || {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(session_rt) => {
                        session_rt.block_on(client.run());
                    }
                    Err(err) => {
                        error!(%err, "Failed to create RDP session Tokio runtime");
                        let mut st = shared_thread.lock().unwrap_or_else(|e| e.into_inner());
                        st.state = SessionState::Failed(format!("Runtime error: {err}"));
                        repaint_thread();
                    }
                }
            })
            .context("failed to spawn RDP session thread")?;

        let title = profile.display_title();
        let scaling_mode = profile.display.scaling_mode;
        let show_connection_bar = profile.display.display_connection_bar;
        let pin_connection_bar = profile.display.pin_connection_bar;
        let clipboard_enabled = profile.local_resources.redirect_clipboard;

        Ok(Self {
            id,
            profile,
            title,
            scaling_mode,
            show_connection_bar,
            pin_connection_bar,
            bar_x_ratio: 0.5,
            bar_last_width: 340.0,
            bar_collapsed: false,
            bar_revealed: false,
            bar_last_click: None,
            scroll_rem_x: 0.0,
            scroll_rem_y: 0.0,
            clipboard_enabled,
            input_sender,
            shared,
            input_db: Database::new(),
            modifiers_held: HeldModifiers::default(),
            last_sent_resize: Some((width, height, 100)),
            pending_resize: None,
            last_uploaded_gen: 0,
            texture: None,
            last_pointer_gen: 0,
            cached_cursor_state: CachedCursorState::Default,
            user_disconnected: false,
            auto_reconnect_attempt: 0,
            auto_reconnect_next_at: None,
            auto_reconnect_cancelled: false,
            typing_cancel: Arc::new(AtomicBool::new(false)),
            typing_active: Arc::new(AtomicBool::new(false)),
            recorder: None,
            _wg_tunnel: wg_tunnel,
            _ssh_tunnel: ssh_tunnel,
            #[cfg(windows)]
            _win_clipboard: win_clipboard,
            #[cfg(windows)]
            _drive_watcher: drive_watcher,
            #[cfg(target_os = "macos")]
            mac_clipboard,
        })
    }

    /// Polls platform-specific main-thread hooks (macOS NSPasteboard polling).
    pub fn poll_platform_hooks(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(cb) = &mut self.mac_clipboard {
            cb.poll();
        }
    }

    /// Sends one or more `ironrdp::input::Operation`s through the input state database.
    pub fn send_operations<I>(&mut self, ops: I)
    where
        I: IntoIterator<Item = Operation>,
    {
        let fast_path = self.input_db.apply(ops);
        if !fast_path.is_empty() {
            let _ = self
                .input_sender
                .try_send(RdpInputEvent::FastPath(fast_path));
        }
    }

    pub fn send_mouse_move(&mut self, x: u16, y: u16) {
        self.send_operations([Operation::MouseMove(MousePosition { x, y })]);
    }

    pub fn send_mouse_button(&mut self, button: MouseButton, pressed: bool) {
        let op = if pressed {
            Operation::MouseButtonPressed(button)
        } else {
            Operation::MouseButtonReleased(button)
        };
        self.send_operations([op]);
    }

    /// Sends vertical or horizontal mouse wheel rotation in raw Windows `WHEEL_DELTA` units
    /// (`120` = 1 standard mouse notch). Large fast-fling deltas are split cleanly into wire-safe
    /// `[-255, 255]` chunks so nothing is silently truncated.
    pub fn send_wheel(&mut self, horizontal: bool, wheel_units: i32) {
        let chunks = split_wheel_units(wheel_units);
        if chunks.is_empty() {
            return;
        }
        let ops: Vec<Operation> = chunks
            .into_iter()
            .map(|chunk| {
                Operation::WheelRotations(WheelRotations {
                    is_vertical: !horizontal,
                    rotation_units: chunk,
                })
            })
            .collect();
        self.send_operations(ops);
    }

    /// Accumulates fractional `WHEEL_DELTA` units (for Windows Precision Touchpads and macOS/Wayland
    /// trackpads) and forwards whole units cleanly with zero lost micro-scrolls.
    pub fn send_wheel_fractional(&mut self, horizontal: bool, delta_units: f32) {
        if !delta_units.is_finite() || delta_units.abs() < 1e-4 {
            return;
        }
        let rem = if horizontal {
            &mut self.scroll_rem_x
        } else {
            &mut self.scroll_rem_y
        };
        // Reset residual remainder if the user reverses scroll direction
        if (*rem > 0.0 && delta_units < 0.0) || (*rem < 0.0 && delta_units > 0.0) {
            *rem = 0.0;
        }
        let total = *rem + delta_units;
        let whole = total.trunc() as i32;
        *rem = total - whole as f32;
        if whole != 0 {
            self.send_wheel(horizontal, whole);
        }
    }

    /// Releases every currently held key/button (called on focus loss to prevent stuck modifiers).
    pub fn release_all_input(&mut self) {
        let events = self.input_db.release_all();
        self.modifiers_held.clear();
        self.scroll_rem_x = 0.0;
        self.scroll_rem_y = 0.0;
        if !events.is_empty() {
            let _ = self.input_sender.try_send(RdpInputEvent::FastPath(events));
        }
    }

    /// Schedules a debounced MS-RDPEDISP dynamic resize so window dragging doesn't flood the server.
    pub fn schedule_resize(&mut self, width: u16, height: u16, scale_factor: u32) {
        let w = width.clamp(640, 8192) & !1;
        let h = height.clamp(480, 8192);
        let target = (w, h, scale_factor.clamp(100, 500));
        if self.last_sent_resize == Some(target) {
            return;
        }
        self.pending_resize = Some((target, Instant::now() + Duration::from_millis(280)));
    }

    /// Flushes a debounced resize once the user finishes dragging the window edge.
    pub fn flush_pending_resize(&mut self) {
        if let Some(((w, h, scale), deadline)) = self.pending_resize
            && Instant::now() >= deadline
        {
            self.pending_resize = None;
            if self.last_sent_resize != Some((w, h, scale)) {
                let res = self.input_sender.try_send(RdpInputEvent::Resize {
                    width: w,
                    height: h,
                    scale_factor: scale,
                    physical_size: None,
                });
                if res.is_ok() {
                    self.last_sent_resize = Some((w, h, scale));
                }
            }
        }
    }

    /// Requests a graceful RDP disconnect.
    pub fn disconnect(&mut self) {
        unregister_audio_monitor(self.id);
        self.user_disconnected = true;
        self.auto_reconnect_next_at = None;
        if let Some(rec) = self.recorder.take() {
            rec.abort();
        }
        self.cancel_typing();
        self.release_all_input();
        self.input_sender.request_graceful_close();
        if let Ok(mut st) = self.shared.lock() {
            if let Some(tx) = st.pending_reconnect.take() {
                let _ = tx.send(AutoReconnectDecision::Stop);
            }
            if st.state.is_live() {
                st.state = SessionState::Disconnected("Closed by user".to_owned());
            }
        }
    }

    /// Uploads the latest RDP framebuffer into the session's GPU texture if `frame_generation`
    /// changed (shared by both the main viewer and Live Multi-Session Wall View).
    pub fn sync_gpu_texture(&mut self, ctx: &egui::Context) {
        let st = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let needs_upload = st.frame_generation != self.last_uploaded_gen
            && st.width > 0
            && st.height > 0
            && st.rgba.len() == usize::from(st.width) * usize::from(st.height) * 4;
        if needs_upload {
            let color_image = egui::ColorImage::from_rgba_unmultiplied(
                [usize::from(st.width), usize::from(st.height)],
                &st.rgba,
            );
            match &mut self.texture {
                Some(handle) => handle.set(color_image, egui::TextureOptions::LINEAR),
                None => {
                    self.texture = Some(ctx.load_texture(
                        format!("rdp_fb_{}", self.id),
                        color_image,
                        egui::TextureOptions::LINEAR,
                    ));
                }
            }
            self.last_uploaded_gen = st.frame_generation;
        }
    }

    pub fn is_recording(&self) -> bool {
        self.recorder.is_some()
    }

    pub fn recording_elapsed_secs(&self) -> Option<u64> {
        self.recorder.as_ref().map(|r| r.elapsed().as_secs())
    }

    pub fn start_recording(&mut self) -> Result<()> {
        if self.recorder.is_some() {
            return Ok(());
        }
        let rec = SessionRecorder::start(self.id)?;
        self.recorder = Some(rec);
        self.poll_recorder();
        if let Ok(mut st) = self.shared.lock() {
            st.push_log("Started session clip recording");
        }
        Ok(())
    }

    pub fn stop_recording(&mut self) -> Result<FinishedRecording> {
        let Some(rec) = self.recorder.take() else {
            bail!("not currently recording");
        };
        let finished = rec.stop()?;
        if let Ok(mut st) = self.shared.lock() {
            st.push_log(format!(
                "Stopped clip recording ({} frames, {}s)",
                finished.frame_count,
                finished.duration.as_secs()
            ));
        }
        Ok(finished)
    }

    pub fn poll_recorder(&mut self) {
        let Some(rec) = &mut self.recorder else {
            return;
        };
        if let Ok(st) = self.shared.lock()
            && st.state == SessionState::Connected
        {
            rec.maybe_capture(st.frame_generation, st.width, st.height, &st.rgba);
        }
    }

    /// Executes a saved command snippet / keystroke macro asynchronously with `Esc` cancellation.
    pub fn run_snippet_macro(&mut self, rt_handle: &tokio::runtime::Handle, body: &str) -> usize {
        self.cancel_typing();
        let steps = parse_macro_steps(body, 4096);
        let step_count = steps.len();
        if step_count == 0 {
            return 0;
        }

        self.release_all_input();
        let cancel = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicBool::new(true));
        self.typing_cancel = Arc::clone(&cancel);
        self.typing_active = Arc::clone(&active);

        let sender = self.input_sender.clone();
        if let Ok(mut st) = self.shared.lock() {
            st.push_log(format!("Running snippet macro ({step_count} step(s))"));
        }

        rt_handle.spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let mut db = Database::new();
            'outer: for step in steps {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                match step {
                    MacroStep::SleepMs(ms) => {
                        let chunks = (ms / 50).max(1);
                        let rem = ms % 50;
                        for _ in 0..chunks {
                            if cancel.load(Ordering::Relaxed) {
                                break 'outer;
                            }
                            tokio::time::sleep(Duration::from_millis(ms.min(50))).await;
                        }
                        if rem > 0 && !cancel.load(Ordering::Relaxed) {
                            tokio::time::sleep(Duration::from_millis(rem)).await;
                        }
                    }
                    MacroStep::Keys(seq) => {
                        let fast_path = db.apply(seq);
                        if !fast_path.is_empty() {
                            let mut pending = RdpInputEvent::FastPath(fast_path);
                            loop {
                                if cancel.load(Ordering::Relaxed) {
                                    break 'outer;
                                }
                                match sender.try_send(pending) {
                                    Ok(()) => break,
                                    Err(tokio::sync::mpsc::error::TrySendError::Full(ev)) => {
                                        pending = ev;
                                        tokio::time::sleep(Duration::from_millis(6)).await;
                                    }
                                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                        break 'outer;
                                    }
                                }
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(4)).await;
                    }
                }
            }
            let release = db.release_all();
            if !release.is_empty() {
                let _ = sender.try_send(RdpInputEvent::FastPath(release));
            }
            active.store(false, Ordering::SeqCst);
        });

        step_count
    }

    /// Cancels any active asynchronous "Paste as Keystrokes" typing job.
    pub fn cancel_typing(&self) {
        self.typing_cancel.store(true, Ordering::SeqCst);
        self.typing_active.store(false, Ordering::SeqCst);
    }

    /// Returns `true` while a "Paste as Keystrokes" job is actively typing into the remote session.
    pub fn is_typing(&self) -> bool {
        self.typing_active.load(Ordering::Relaxed)
    }

    /// Types arbitrary text into the remote desktop as paced hardware PC/AT scancodes & Unicode
    /// keystrokes ("Paste as Keystrokes"). Works on Windows lock screens, UAC prompts, and
    /// servers where RDP clipboard redirection is disabled.
    pub fn type_text_as_keystrokes(
        &mut self,
        rt_handle: &tokio::runtime::Handle,
        text: &str,
    ) -> usize {
        self.cancel_typing();
        let sequences = text_to_rdp_keystrokes(text, 4096);
        let char_count = sequences.len();
        if char_count == 0 {
            return 0;
        }

        // Release any local modifier keys (such as Ctrl+Alt from Ctrl+Alt+V) before typing
        self.release_all_input();

        let cancel = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicBool::new(true));
        self.typing_cancel = Arc::clone(&cancel);
        self.typing_active = Arc::clone(&active);

        let sender = self.input_sender.clone();
        if let Ok(mut st) = self.shared.lock() {
            st.push_log(format!("Typing {char_count} character(s) as keystrokes"));
        }

        rt_handle.spawn(async move {
            // Brief settle pause so remote modifier releases are processed cleanly
            tokio::time::sleep(Duration::from_millis(60)).await;
            let mut db = Database::new();
            'outer: for seq in sequences {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let fast_path = db.apply(seq);
                if !fast_path.is_empty() {
                    let mut pending = RdpInputEvent::FastPath(fast_path);
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            break 'outer;
                        }
                        match sender.try_send(pending) {
                            Ok(()) => break,
                            Err(tokio::sync::mpsc::error::TrySendError::Full(ev)) => {
                                pending = ev;
                                tokio::time::sleep(Duration::from_millis(6)).await;
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                break 'outer;
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(4)).await;
            }
            let release = db.release_all();
            if !release.is_empty() {
                let _ = sender.try_send(RdpInputEvent::FastPath(release));
            }
            active.store(false, Ordering::SeqCst);
        });

        char_count
    }

    /// Copies the live remote desktop framebuffer straight to the local OS clipboard as an image.
    pub fn copy_screenshot_to_clipboard(&self) -> Result<(u16, u16)> {
        let (w, h, rgba) = {
            let st = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if st.width == 0 || st.height == 0 || st.rgba.is_empty() {
                bail!("no frame available yet to copy");
            }
            (st.width, st.height, st.rgba.clone())
        };
        let mut clipboard = arboard::Clipboard::new().context("failed to open system clipboard")?;
        clipboard
            .set_image(arboard::ImageData {
                width: usize::from(w),
                height: usize::from(h),
                bytes: std::borrow::Cow::Owned(rgba),
            })
            .context("failed to copy screenshot image to clipboard")?;
        Ok((w, h))
    }

    /// Transfers local files dropped onto the live RDP canvas into the remote session:
    /// - On Windows with clipboard redirection enabled: stages native `CF_HDROP` so MS-RDPECLIP
    ///   advertises the files immediately and triggers `Ctrl+V` after a short sync delay.
    /// - Fallback (macOS/Linux or clipboard disabled): copies dropped files into the first
    ///   configured Shared Folder (`\\tsclient\<name>`).
    pub fn transfer_dropped_files(
        &mut self,
        rt_handle: &tokio::runtime::Handle,
        paths: &[PathBuf],
    ) -> Result<String> {
        let valid_paths: Vec<PathBuf> = paths.iter().filter(|p| p.exists()).cloned().collect();
        if valid_paths.is_empty() {
            bail!("No readable local files found in drop.");
        }
        let count = valid_paths.len();

        #[cfg(windows)]
        if self.clipboard_enabled {
            stage_windows_cf_hdrop(&valid_paths)?;
            self.release_all_input();
            let sender = self.input_sender.clone();
            rt_handle.spawn(async move {
                // Allow MS-RDPECLIP FormatList/FormatListResponse to synchronize with the remote host
                tokio::time::sleep(Duration::from_millis(220)).await;
                let mut db = Database::new();
                let ops = [
                    Operation::KeyPressed(crate::keymap::SCANCODE_LCTRL),
                    Operation::KeyPressed(crate::keymap::SCANCODE_V),
                    Operation::KeyReleased(crate::keymap::SCANCODE_V),
                    Operation::KeyReleased(crate::keymap::SCANCODE_LCTRL),
                ];
                let fp = db.apply(ops);
                if !fp.is_empty() {
                    let _ = sender.try_send(RdpInputEvent::FastPath(fp));
                }
            });
            let msg = if count == 1 {
                let name = valid_paths[0]
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file");
                format!("Sending '{name}' to remote desktop (Ctrl+V)")
            } else {
                format!("Sending {count} file(s) to remote desktop (Ctrl+V)")
            };
            if let Ok(mut st) = self.shared.lock() {
                st.push_log(msg.clone());
            }
            return Ok(msg);
        }

        // Cross-platform fallback: copy into first configured shared folder (\\tsclient\<share>)
        let _ = rt_handle;
        if let Some(folder) = self
            .profile
            .local_resources
            .shared_folders
            .iter()
            .find(|f| f.path.is_dir())
        {
            let mut copied = 0usize;
            for src in &valid_paths {
                let Some(fname) = src.file_name() else {
                    continue;
                };
                let dst = folder.path.join(fname);
                if src.is_file() {
                    std::fs::copy(src, &dst).with_context(|| {
                        format!("failed to copy {} into shared folder", src.display())
                    })?;
                    copied += 1;
                } else if src.is_dir() {
                    copy_dir_recursive(src, &dst)?;
                    copied += 1;
                }
            }
            let share_name = if folder.name.trim().is_empty() {
                "Share1"
            } else {
                folder.name.trim()
            };
            let msg = format!("Copied {copied} item(s) to \\\\tsclient\\{share_name}");
            if let Ok(mut st) = self.shared.lock() {
                st.push_log(msg.clone());
            }
            return Ok(msg);
        }

        if cfg!(windows) {
            bail!(
                "Enable Clipboard redirection (or configure a Shared Folder) in Local Resources to drag-and-drop files."
            );
        } else {
            bail!(
                "Configure a Shared Folder in Options → Local Resources to drag-and-drop files on this OS."
            );
        }
    }

    /// Saves the current remote desktop framebuffer to a lossless PNG file.
    pub fn save_screenshot(&self, path: &Path) -> Result<()> {
        let (w, h, rgba) = {
            let st = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if st.width == 0 || st.height == 0 || st.rgba.is_empty() {
                bail!("no frame available yet to capture");
            }
            (u32::from(st.width), u32::from(st.height), st.rgba.clone())
        };
        image::save_buffer(path, &rgba, w, h, image::ColorType::Rgba8)
            .with_context(|| format!("failed to save screenshot to {}", path.display()))
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        unregister_audio_monitor(self.id);
    }
}

fn update_fps(st: &mut SessionSharedState, window_start: &mut Instant, count: &mut u32) {
    st.telemetry.frames_received = st.telemetry.frames_received.saturating_add(1);
    *count = count.saturating_add(1);
    let elapsed = window_start.elapsed().as_secs_f32();
    if elapsed >= 0.75 {
        st.telemetry.fps = (*count as f32) / elapsed;
        *count = 0;
        *window_start = Instant::now();
    }
}

fn map_connection_type(speed: ConnectionSpeed) -> ConnectionType {
    match speed {
        ConnectionSpeed::Modem56k => ConnectionType::Modem,
        ConnectionSpeed::LowSpeedBroadband => ConnectionType::BroadbandLow,
        ConnectionSpeed::Satellite => ConnectionType::Satellite,
        ConnectionSpeed::HighSpeedBroadband => ConnectionType::BroadbandHigh,
        ConnectionSpeed::Wan => ConnectionType::Wan,
        ConnectionSpeed::Lan => ConnectionType::Lan,
        ConnectionSpeed::AutoDetect => ConnectionType::Autodetect,
    }
}

fn build_performance_flags(profile: &ConnectionProfile) -> PerformanceFlags {
    let mut flags = PerformanceFlags::default();
    let exp = &profile.experience;
    if !exp.desktop_background {
        flags |= PerformanceFlags::DISABLE_WALLPAPER;
    }
    if !exp.show_window_drag {
        flags |= PerformanceFlags::DISABLE_FULLWINDOWDRAG;
    }
    if !exp.menu_window_animation {
        flags |= PerformanceFlags::DISABLE_MENUANIMATIONS;
    }
    if !exp.visual_styles {
        flags |= PerformanceFlags::DISABLE_THEMING;
    }
    if exp.font_smoothing {
        flags |= PerformanceFlags::ENABLE_FONT_SMOOTHING;
    }
    if exp.desktop_composition {
        flags |= PerformanceFlags::ENABLE_DESKTOP_COMPOSITION;
    }
    flags
}

fn map_remote_guard(setting: RemoteGuardSetting) -> RemoteGuardMode {
    match setting {
        RemoteGuardSetting::Disabled => RemoteGuardMode::Disabled,
        RemoteGuardSetting::Negotiate => RemoteGuardMode::Negotiate,
        RemoteGuardSetting::KerberosOnly => RemoteGuardMode::Kerberos,
        RemoteGuardSetting::NtlmOnly => RemoteGuardMode::Ntlm,
    }
}

#[cfg(feature = "gateway")]
fn normalize_gateway_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains(':') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}:443")
    }
}

#[cfg(windows)]
fn attach_windows_rdpdr(
    profile: &ConnectionProfile,
    client: RdpClient,
) -> Result<(RdpClient, Option<ironrdp_rdpdr_native::LogicalDriveWatcher>)> {
    use ironrdp_daemon::drives::{logical_drive_factory, watch_logical_drives};
    use ironrdp_rdpdr_native::{
        FIRST_NAMED_DRIVE_DEVICE_ID, PortSelection, RedirectedDrive, WindowsPortRedirection,
        WindowsPrinterRedirection, WindowsPrinterSelection, WindowsRdpdrBackendFactory,
    };

    let lr = &profile.local_resources;
    let has_drives = lr.redirect_drives_mode != DriveRedirectMode::None;
    if !lr.redirect_smartcards && !lr.redirect_printers && !lr.redirect_ports && !has_drives {
        return Ok((client, None));
    }

    let mut named_drives = Vec::new();
    if lr.redirect_drives_mode == DriveRedirectMode::CustomFolders {
        for (idx, folder) in lr.shared_folders.iter().enumerate() {
            if let Ok(canon) = std::fs::canonicalize(&folder.path)
                && canon.is_dir()
            {
                let s = canon.to_string_lossy();
                let clean_path = s
                    .strip_prefix(r"\\?\")
                    .map(std::path::PathBuf::from)
                    .unwrap_or(canon);
                let device_id = FIRST_NAMED_DRIVE_DEVICE_ID + idx as u32;
                let share_name = if folder.name.trim().is_empty() {
                    format!("Share{}", idx + 1)
                } else {
                    folder.name.trim().to_owned()
                };
                if let Ok(drive) = RedirectedDrive::new(device_id, &share_name, clean_path, false) {
                    named_drives.push(drive);
                }
            }
        }
    }

    let base_factory = WindowsRdpdrBackendFactory::from_drives(named_drives)
        .context("invalid redirected drive configuration")?;
    let drive_selection = match lr.redirect_drives_mode {
        DriveRedirectMode::AllLocalDrives => DriveRedirection::all(),
        DriveRedirectMode::DynamicDrives => DriveRedirection::default().with_dynamic(true),
        DriveRedirectMode::None | DriveRedirectMode::CustomFolders => DriveRedirection::default(),
    };
    let (factory, watched_sel) = logical_drive_factory(Some(base_factory), drive_selection)?;
    let factory = factory.context("failed to assemble Windows RDPDR drive factory")?;

    let printers = if lr.redirect_printers {
        WindowsPrinterRedirection::new(WindowsPrinterSelection::All)
    } else {
        WindowsPrinterRedirection::default()
    };
    let ports = if lr.redirect_ports {
        WindowsPortRedirection {
            serial: PortSelection::All,
            parallel: PortSelection::All,
        }
    } else {
        WindowsPortRedirection {
            serial: PortSelection::None,
            parallel: PortSelection::None,
        }
    };

    let factory = factory
        .with_smartcard(lr.redirect_smartcards)
        .with_printer_redirection(printers)
        .with_port_redirection(ports);

    let watcher = watched_sel.and_then(|sel| watch_logical_drives(sel, client.input_sender()).ok());
    Ok((
        client.with_rdpdr_backend_factory(Box::new(factory)),
        watcher,
    ))
}

/// Builds a Win32 `CF_HDROP` memory block (`DROPFILES` header + UTF-16LE NUL-separated paths +
/// double-NUL terminator) so `ironrdp-cliprdr-native::WinClipboard` advertises dropped files
/// over MS-RDPECLIP immediately.
pub fn build_cf_hdrop_bytes(paths: &[PathBuf]) -> Result<Vec<u8>> {
    if paths.is_empty() {
        bail!("cannot build CF_HDROP with zero paths");
    }
    let mut wide_units: Vec<u16> = Vec::new();
    for path in paths {
        let raw = path.to_string_lossy();
        let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        if clean.is_empty() {
            continue;
        }
        wide_units.extend(clean.encode_utf16());
        wide_units.push(0);
    }
    if wide_units.is_empty() {
        bail!("cannot build CF_HDROP with empty paths");
    }
    wide_units.push(0); // final double-NUL terminator

    // DROPFILES (20 bytes): pFiles=20, pt=(0,0), fNC=0, fWide=1
    let mut bytes = Vec::with_capacity(20 + wide_units.len() * 2);
    bytes.extend_from_slice(&20u32.to_le_bytes());
    bytes.extend_from_slice(&0i32.to_le_bytes());
    bytes.extend_from_slice(&0i32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    for unit in wide_units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(bytes)
}

#[cfg(windows)]
fn stage_windows_cf_hdrop(paths: &[PathBuf]) -> Result<()> {
    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

    const CF_HDROP: u32 = 15;
    let payload = build_cf_hdrop_bytes(paths)?;

    // Retry opening clipboard briefly in case another app has it open transiently
    let mut opened = false;
    for _ in 0..6 {
        // SAFETY: Win32 clipboard API called with None (current task owns clipboard).
        if unsafe { OpenClipboard(None) }.is_ok() {
            opened = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    if !opened {
        bail!("Windows clipboard is busy — could not stage dropped files.");
    }

    let result: Result<()> = (|| {
        // SAFETY: Clipboard is open by this thread.
        unsafe { EmptyClipboard() }.context("EmptyClipboard failed")?;

        let hmem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, payload.len()) }
            .context("GlobalAlloc for CF_HDROP failed")?;
        let ptr = unsafe { GlobalLock(hmem) } as *mut u8;
        if ptr.is_null() {
            let _ = unsafe { GlobalFree(Some(hmem)) };
            bail!("GlobalLock returned null");
        }
        // SAFETY: `hmem` was allocated with `payload.len()` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr, payload.len());
            let _ = GlobalUnlock(hmem);
        }

        if let Err(err) = unsafe { SetClipboardData(CF_HDROP, Some(HANDLE(hmem.0))) } {
            let _ = unsafe { GlobalFree(Some(hmem)) };
            return Err(anyhow::anyhow!("SetClipboardData(CF_HDROP) failed: {err}"));
        }
        Ok(())
    })();

    // SAFETY: Always close clipboard before returning.
    let _ = unsafe { CloseClipboard() };
    result
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)
        .with_context(|| format!("failed to create directory {}", dst.display()))?;
    for entry in std::fs::read_dir(src)
        .with_context(|| format!("failed to read directory {}", src.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target)?;
        } else {
            std::fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sound")]
    #[test]
    fn audio_capture_sets_standard_ms_rdpeai_without_experimental_multi_endpoints_by_default() {
        let mut profile = ConnectionProfile::default();
        profile.general.computer = "192.0.2.10".to_owned();
        profile.general.username = "Administrator".to_owned();
        profile.local_resources.audio_recording = true;
        assert!(!profile.local_resources.experimental_multi_audio_endpoints);

        let cfg = build_ironrdp_config(
            &profile,
            &SessionCredentials::default(),
            Uuid::new_v4(),
            Arc::new(Mutex::new(TrustedCertStore::default())),
            None,
            None,
        )
        .expect("build ironrdp config");

        assert!(cfg.channels().audio_capture);
        assert!(cfg.connector().enable_audio_capture);
        assert!(!cfg.channels().audio_endpoints.enabled);
        assert!(!cfg.connector().redirect_multiple_audio_devices);
    }

    #[test]
    fn audio_input_monitor_classifies_rdpeai_events_and_encodes_fix_macro() {
        assert_eq!(
            classify_rdpeai_trace("ironrdp_rdpeai::client", "AUDIO_INPUT version negotiated"),
            Some(MicChannelStatus::Negotiated)
        );
        assert_eq!(
            classify_rdpeai_trace("ironrdp_rdpeai::client", "AUDIO_INPUT formats negotiated"),
            Some(MicChannelStatus::Negotiated)
        );
        assert_eq!(
            classify_rdpeai_trace("ironrdp_rdpeai::client", "AUDIO_INPUT capture opened"),
            Some(MicChannelStatus::Capturing)
        );
        assert!(matches!(
            classify_rdpeai_trace("ironrdp_rdpeai::client", "AUDIO_INPUT capture open failed"),
            Some(MicChannelStatus::Error(_))
        ));
        assert_eq!(
            classify_rdpeai_trace("ironrdp_rdpeai::client", "unrelated debug log"),
            None
        );

        let macro_str = remote_mic_fix_macro();
        assert!(macro_str.starts_with("{WIN+R}{WAIT:450}powershell"));
        assert!(macro_str.contains("-EncodedCommand"));
        assert!(macro_str.ends_with("{ENTER}"));
    }

    #[test]
    fn builds_valid_cf_hdrop_utf16le_payload() {
        let paths = vec![
            PathBuf::from(r"\\?\C:\Users\test\report.pdf"),
            PathBuf::from(r"C:\Temp\notes.txt"),
        ];
        let raw = build_cf_hdrop_bytes(&paths).expect("CF_HDROP bytes");
        assert!(raw.len() > 20);
        // Header: pFiles=20, pt=(0,0), fNC=0, fWide=1
        assert_eq!(u32::from_le_bytes(raw[0..4].try_into().unwrap()), 20);
        assert_eq!(u32::from_le_bytes(raw[16..20].try_into().unwrap()), 1);

        // Decode UTF-16LE body and confirm verbatim prefix was stripped + double-NUL terminated
        let u16s: Vec<u16> = raw[20..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(u16s[u16s.len() - 2..], [0, 0]);
        let joined = String::from_utf16(&u16s[..u16s.len() - 2]).unwrap();
        let parts: Vec<&str> = joined.split('\0').collect();
        assert_eq!(
            parts,
            vec![r"C:\Users\test\report.pdf", r"C:\Temp\notes.txt"]
        );
    }

    #[test]
    fn split_wheel_units_chunks_wire_safely() {
        assert!(split_wheel_units(0).is_empty());
        assert_eq!(split_wheel_units(120), vec![120]);
        assert_eq!(split_wheel_units(-120), vec![-120]);
        assert_eq!(split_wheel_units(255), vec![255]);
        assert_eq!(split_wheel_units(-255), vec![-255]);
        assert_eq!(split_wheel_units(480), vec![255, 225]);
        assert_eq!(split_wheel_units(-600), vec![-255, -255, -90]);
        for total in [-1000, -511, -120, -1, 1, 120, 511, 1000] {
            let chunks = split_wheel_units(total);
            assert!(chunks.iter().all(|&c| (-255..=255).contains(&c) && c != 0));
            let sum: i32 = chunks.into_iter().map(i32::from).sum();
            assert_eq!(sum, total);
        }
    }

    #[test]
    fn classify_auth_failure_maps_ntstatus_cleanly() {
        let msg =
            classify_auth_failure("CredSSP server returned STATUS_LOGON_FAILURE [0xc000006d]");
        assert!(msg.is_some());
        assert!(msg.unwrap().contains("did not work"));

        assert!(classify_auth_failure("STATUS_ACCOUNT_LOCKED_OUT").is_some());
        assert!(classify_auth_failure("0xc0000071").is_some());
        assert!(classify_auth_failure("TCP connection timed out").is_none());
    }

    #[test]
    fn decoded_pointer_to_cursor_image_validates_and_clamps_hotspot() {
        // Invisible 0x0 pointer -> None (treated as hidden)
        let invisible = DecodedPointer::new_invisible();
        assert!(decoded_pointer_to_cursor_image(&invisible).is_none());

        // Valid 32x32 resize cursor with out-of-bounds hotspot gets clamped safely to 31
        let ptr = DecodedPointer {
            width: 32,
            height: 32,
            hotspot_x: 40,
            hotspot_y: 16,
            bitmap_data: vec![255u8; 32 * 32 * 4],
        };
        let img = decoded_pointer_to_cursor_image(&ptr).expect("valid cursor bitmap");
        assert_eq!(img.size, [32, 32]);
        assert_eq!(img.hotspot, [31, 16]);
        assert_eq!(img.rgba.len(), 32 * 32 * 4);

        // Truncated buffer is rejected safely instead of panicking in winit
        let bad = DecodedPointer {
            width: 32,
            height: 32,
            hotspot_x: 0,
            hotspot_y: 0,
            bitmap_data: vec![0u8; 10],
        };
        assert!(decoded_pointer_to_cursor_image(&bad).is_none());
    }
}
