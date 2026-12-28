use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui::{
    Align, Color32, ColorImage, CursorIcon, Frame, Layout, Pos2, Rect, RichText, Sense, Stroke,
    TextureOptions, Vec2,
};
use ironrdp::input::{MouseButton, Operation};

use crate::keymap::{
    SCANCODE_C, SCANCODE_LALT, SCANCODE_LCTRL, SCANCODE_LSHIFT, SCANCODE_V, SCANCODE_X,
    combo_alt_f4, combo_alt_tab, combo_ctrl_alt_del, combo_print_screen, combo_task_manager,
    combo_win_key, egui_key_to_scancode,
};
use crate::profile::{KeyboardHookMode, ScalingMode};
use crate::session::{
    ActiveSession, CachedCursorState, MicChannelStatus, RemotePointer, SessionState,
    decoded_pointer_to_cursor_image,
};
use crate::snippets::CommandSnippet;
use crate::win_hook::{HookCaptureMode, HookKeyEvent, SystemKeyboardHook};

/// Actions emitted by an active RDP viewer back to `RustopApp`.
pub enum ViewerAction {
    Minimize,
    ToggleFullscreen,
    /// Triggered when the user pulls the fullscreen top connection bar downward like a native title bar.
    DragUnmaximize(Pos2),
    ToggleCaptureProtection,
    ToggleMaskAddresses,
    Disconnect,
    Reconnect,
    CancelAutoReconnect,
    WaitForReboot,
    CancelRebootWatch,
    BackToLauncher,
    SaveScreenshot,
    CopyScreenshot,
    TypeClipboard,
    OpenQuickSwitch,
    ToggleWallView,
    ToggleRecording,
    RunSnippet(String),
    OpenSnippetsManager,
    ToggleMicrophone,
    OpenMicDiagnostics,
    LockApp,
    DropFiles(Vec<PathBuf>),
}

/// Renders the active RDP session canvas, flat fullscreen title bar, input forwarding, and optional diagnostics drawer.
#[allow(clippy::too_many_arguments)]
pub fn show_session_viewer(
    ui: &mut egui::Ui,
    session: &mut ActiveSession,
    is_fullscreen: bool,
    show_diagnostics: &mut bool,
    protect_from_capture: bool,
    mask_addresses: bool,
    lock_configured: bool,
    snippets: &[CommandSnippet],
    reboot_watch_secs: Option<u64>,
    toast: Option<(bool, &str)>,
    external_modal_open: bool,
    kbd_hook: &SystemKeyboardHook,
) -> Vec<ViewerAction> {
    let mut actions = Vec::new();
    let ctx = ui.ctx().clone();

    session.poll_platform_hooks();
    session.poll_recorder();
    session.flush_pending_resize();
    if session.is_recording() {
        ctx.request_repaint_after(Duration::from_millis(200));
    }

    // Release all remote held keys if the OS window loses focus (prevents stuck Ctrl/Alt/Shift!)
    let window_focused = ctx.input(|i| i.focused);
    if !window_focused {
        session.release_all_input();
    }

    // Snapshot lightweight shared metadata & upload GPU texture / hardware cursor only when changed
    let (state, fb_w, fb_h, telemetry, mic_status, connected_at, logs_snapshot) = {
        let st = session.shared.lock().unwrap_or_else(|e| e.into_inner());
        let needs_upload = st.frame_generation != session.last_uploaded_gen
            && st.width > 0
            && st.height > 0
            && st.rgba.len() == usize::from(st.width) * usize::from(st.height) * 4;

        if needs_upload {
            let color_image = ColorImage::from_rgba_unmultiplied(
                [usize::from(st.width), usize::from(st.height)],
                &st.rgba,
            );
            match &mut session.texture {
                Some(handle) => handle.set(color_image, TextureOptions::LINEAR),
                None => {
                    session.texture = Some(ctx.load_texture(
                        format!("rdp_fb_{}", session.id),
                        color_image,
                        TextureOptions::LINEAR,
                    ));
                }
            }
            session.last_uploaded_gen = st.frame_generation;
        }

        // Refresh cached native OS hardware cursor only when the RDP server actually changed it
        // (preserves `Arc::as_ptr` across frames so `egui-winit` reuses the native HCURSOR/NSCursor).
        if st.pointer_generation != session.last_pointer_gen {
            session.cached_cursor_state = match &st.pointer {
                RemotePointer::Default => CachedCursorState::Default,
                RemotePointer::Hidden => CachedCursorState::Hidden,
                RemotePointer::Bitmap(ptr) => {
                    if ptr.width == 0 || ptr.height == 0 {
                        CachedCursorState::Hidden
                    } else if let Some(img) = decoded_pointer_to_cursor_image(ptr) {
                        CachedCursorState::Custom(img)
                    } else {
                        CachedCursorState::Default
                    }
                }
            };
            session.last_pointer_gen = st.pointer_generation;
        }

        let logs = if *show_diagnostics {
            st.logs.iter().cloned().collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        (
            st.state.clone(),
            st.width,
            st.height,
            st.telemetry.clone(),
            st.mic_status.clone(),
            st.connected_at,
            logs,
        )
    };

    // Optional collapsible live diagnostics drawer at the bottom
    if *show_diagnostics {
        egui::Panel::bottom("rustop_diagnostics_drawer")
            .resizable(true)
            .default_size(150.0)
            .min_size(90.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Session Diagnostics").strong());
                    ui.separator();
                    ui.label(format!("Resolution: {}x{}", fb_w, fb_h));
                    ui.separator();
                    ui.label(format!("FPS: {:.1}", telemetry.fps));
                    if let Some(rtt) = telemetry.average_rtt_ms {
                        ui.separator();
                        ui.label(format!("RTT: {rtt} ms"));
                    }
                    if let Some(bw) = telemetry.bandwidth_kbps {
                        ui.separator();
                        ui.label(format!("BW: {:.1} Mbps", bw as f32 / 1000.0));
                    }
                    ui.separator();
                    ui.label(format!(
                        "TLS: {}  |  Kerberos: {}  |  {}  |  Frames: {}",
                        if telemetry.tls_active { "Yes" } else { "No" },
                        if telemetry.kerberos_active {
                            "Yes"
                        } else {
                            "No"
                        },
                        mic_status.short_label(),
                        telemetry.frames_received
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Close").clicked() {
                            *show_diagnostics = false;
                        }
                    });
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if mask_addresses {
                            ui.label(
                                RichText::new(
                                    "Connection logs are hidden while IP Masking is enabled.",
                                )
                                .weak()
                                .italics(),
                            );
                        } else {
                            for line in &logs_snapshot {
                                ui.monospace(RichText::new(line).size(11.5));
                            }
                        }
                    });
            });
    }

    // Main zero-margin black canvas for remote desktop
    egui::CentralPanel::default()
        .frame(Frame::new().fill(Color32::from_rgb(14, 16, 20)))
        .show(ui, |ui| {
            let panel_rect = ui.max_rect();

            // Check if Dynamic Resize should notify the server about a viewport size change
            if state == SessionState::Connected
                && session.scaling_mode == ScalingMode::DynamicResize
            {
                let ppp = ctx.pixels_per_point();
                let target_w = ((panel_rect.width() * ppp).round() as u32).clamp(640, 8192) as u16;
                let target_h = ((panel_rect.height() * ppp).round() as u32).clamp(480, 8192) as u16;
                let scale_pct = ((ppp * 100.0).round() as u32).clamp(100, 500);
                if (target_w & !1) != fb_w || target_h != fb_h {
                    session.schedule_resize(target_w, target_h, scale_pct);
                }
            }

            // Compute destination image rectangle based on ScalingMode
            let fb_size = Vec2::new(f32::from(fb_w.max(1)), f32::from(fb_h.max(1)));
            let canvas_rect = match session.scaling_mode {
                ScalingMode::DynamicResize | ScalingMode::FitToWindow => {
                    let scale = (panel_rect.width() / fb_size.x)
                        .min(panel_rect.height() / fb_size.y)
                        .max(0.05);
                    let draw_size = fb_size * scale;
                    Rect::from_center_size(panel_rect.center(), draw_size)
                }
                ScalingMode::NativeOneToOne => {
                    let ppp = ctx.pixels_per_point();
                    let logical_size = fb_size / ppp;
                    Rect::from_min_size(panel_rect.min, logical_size)
                }
            };

            // Render remote framebuffer texture (scrollable in 1:1 mode, centered otherwise)
            let canvas_id = ui.make_persistent_id(("rustop_rdp_canvas", session.id));
            let interact_rect = if session.scaling_mode == ScalingMode::NativeOneToOne {
                let mut drawn_rect = canvas_rect;
                egui::ScrollArea::both().show(ui, |ui| {
                    let (resp, painter) =
                        ui.allocate_painter(canvas_rect.size(), Sense::click_and_drag());
                    let _canvas_focus_resp =
                        ui.interact(resp.rect, canvas_id, Sense::click_and_drag());
                    drawn_rect = resp.rect;
                    if let Some(tex) = &session.texture {
                        painter.image(
                            tex.id(),
                            resp.rect,
                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }
                });
                drawn_rect
            } else {
                let _canvas_focus_resp =
                    ui.interact(panel_rect, canvas_id, Sense::click_and_drag());
                if let Some(tex) = &session.texture {
                    ui.painter().image(
                        tex.id(),
                        canvas_rect,
                        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                        Color32::WHITE,
                    );
                }
                canvas_rect
            };

            // Classic mstsc.exe flat connection bar in Full Screen mode (windowed mode uses the
            // native OS title bar + slim top tab strip so zero remote pixels are obscured).
            let bar_hovered = if is_fullscreen
                && (session.show_connection_bar || state != SessionState::Connected)
            {
                render_flat_connection_bar(
                    ui,
                    panel_rect,
                    session,
                    &state,
                    &telemetry,
                    &mic_status,
                    connected_at,
                    is_fullscreen,
                    show_diagnostics,
                    protect_from_capture,
                    mask_addresses,
                    lock_configured,
                    snippets,
                    &mut actions,
                )
            } else {
                false
            };

            // Forward keyboard & mouse events to the remote host when connected and not interacting
            // with bar/modals/text inputs. Importantly, do NOT use `ctx.egui_wants_keyboard_input()`
            // here because Tab focus or our own `canvas_id` focus lock would falsely disable input!
            let modal_open =
                external_modal_open || egui::Popup::is_any_open(&ctx) || ctx.text_edit_focused();
            let canvas_active =
                state == SessionState::Connected && window_focused && !bar_hovered && !modal_open;

            // Lock egui keyboard focus onto the remote desktop canvas whenever active so pressing
            // Tab, Shift+Tab, Arrow keys, or Escape NEVER cycles focus to Rustop's host toolbar
            // buttons in windowed mode (works identically on Windows, macOS, and Linux!).
            if canvas_active {
                ctx.memory_mut(|m| {
                    if !m.has_focus(canvas_id) {
                        m.request_focus(canvas_id);
                    }
                    m.set_focus_lock_filter(
                        canvas_id,
                        egui::EventFilter {
                            tab: true,
                            horizontal_arrows: true,
                            vertical_arrows: true,
                            escape: true,
                        },
                    );
                });
            }

            // Apply the remote server's native OS hardware cursor (resize arrows, I-beam text,
            // link hand, busy spinners, custom app cursors, or hidden) whenever hovering/dragging
            // over the remote desktop canvas. Automatically reverts to normal OS cursors over the
            // connection bar, tab strip, modals, or outer window borders.
            let active_pointer_pos = ctx.input(|i| {
                i.pointer.hover_pos().or_else(|| {
                    i.pointer
                        .any_down()
                        .then(|| i.pointer.latest_pos())
                        .flatten()
                })
            });
            let pointer_over_canvas =
                canvas_active && active_pointer_pos.is_some_and(|p| interact_rect.contains(p));
            if pointer_over_canvas {
                match &session.cached_cursor_state {
                    CachedCursorState::Default => {
                        ctx.set_cursor_image(None);
                    }
                    CachedCursorState::Hidden => {
                        ctx.set_cursor_image(None);
                        ctx.set_cursor_icon(CursorIcon::None);
                    }
                    CachedCursorState::Custom(img) => {
                        ctx.set_cursor_image(Some(img.clone()));
                    }
                }
            } else {
                ctx.set_cursor_image(None);
            }

            // Synchronize the OS-level keyboard hook (Windows WH_KEYBOARD_LL) to match classic mstsc.exe:
            // - Captures Alt+Tab, Win, Win+D/E/R/Tab, Alt+F4, Ctrl+Shift+Esc, Alt+Space, PrintScreen
            //   when KeyboardHookMode permits (Fullscreen by default, or always if OnRemoteComputer).
            // - Captures Ctrl+C/V/X clipboard shortcuts whenever the RDP canvas is focused so egui-winit
            //   never swallows file/rich-object pastes or stalls native MS-RDPECLIP sync.
            let desired_hook_mode = if !canvas_active {
                HookCaptureMode::Off
            } else {
                let remote_os_combos = match session.profile.local_resources.keyboard_hook {
                    KeyboardHookMode::OnRemoteComputer => true,
                    KeyboardHookMode::OnlyWhenFullscreen => is_fullscreen,
                    KeyboardHookMode::OnThisComputer => false,
                };
                if remote_os_combos {
                    HookCaptureMode::FullRemoteShortcuts
                } else {
                    HookCaptureMode::ClipboardKeysOnly
                }
            };
            kbd_hook.set_mode(desired_hook_mode);

            let hook_events = kbd_hook.drain_events();
            if canvas_active {
                forward_session_input(
                    &ctx,
                    session,
                    interact_rect,
                    fb_w,
                    fb_h,
                    is_fullscreen,
                    hook_events,
                    &mut actions,
                );
            }

            // Live Drag-and-Drop File Transfer onto connected RDP sessions
            if state == SessionState::Connected && !modal_open {
                let hovered_count = ctx.input(|i| i.raw.hovered_files.len());
                if hovered_count > 0 {
                    let painter = ctx.layer_painter(egui::LayerId::new(
                        egui::Order::Foreground,
                        ui.make_persistent_id(("rdp_file_drop_overlay", session.id)),
                    ));
                    painter.rect_filled(
                        panel_rect,
                        0.0,
                        Color32::from_rgba_unmultiplied(12, 24, 42, 200),
                    );
                    painter.rect_stroke(
                        panel_rect.shrink(14.0),
                        10.0,
                        Stroke::new(2.0, Color32::from_rgb(76, 178, 255)),
                        egui::StrokeKind::Inside,
                    );
                    let drop_label = if hovered_count == 1 {
                        "Drop file to transfer to remote desktop"
                    } else {
                        "Drop files to transfer to remote desktop"
                    };
                    painter.text(
                        panel_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        drop_label,
                        egui::FontId::proportional(17.0),
                        Color32::WHITE,
                    );
                }

                let dropped_paths: Vec<PathBuf> = ctx.input(|i| {
                    i.raw
                        .dropped_files
                        .iter()
                        .map(|f| f.path().to_path_buf())
                        .collect()
                });
                if !dropped_paths.is_empty() {
                    if let Some(pos) = ctx.input(|i| i.pointer.latest_pos())
                        && let Some((rx, ry)) = map_canvas_pos(pos, interact_rect, fb_w, fb_h)
                    {
                        session.send_mouse_move(rx, ry);
                    }
                    actions.push(ViewerAction::DropFiles(dropped_paths));
                }
            }

            // Status overlay when Connecting, Authenticating, Reconnecting, Disconnected, or Failed
            if state != SessionState::Connected {
                let overlay_title = if mask_addresses {
                    "Protected Host"
                } else {
                    &session.title
                };
                let auto_reconnect_info = session.auto_reconnect_next_at.map(|next_at| {
                    let secs_left = next_at
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        .saturating_add(1);
                    (
                        session.auto_reconnect_attempt.saturating_add(1),
                        session
                            .profile
                            .experience
                            .auto_reconnect_max_attempts
                            .max(1),
                        secs_left,
                    )
                });
                if auto_reconnect_info.is_some() || reboot_watch_secs.is_some() {
                    ctx.request_repaint_after(Duration::from_millis(250));
                }
                render_status_overlay(
                    ui,
                    panel_rect,
                    overlay_title,
                    &state,
                    auto_reconnect_info,
                    reboot_watch_secs,
                    &mut actions,
                );
            }

            // Non-blocking bottom-right toast pill (Copy Screenshot, Type Clipboard, File Drop, etc.)
            if let Some((ok, msg)) = toast {
                render_viewer_toast(ui, panel_rect, ok, msg);
            }
        });

    actions
}

/// Vector icon shapes for the classic flat RDP fullscreen connection bar.
/// Drawn directly with `egui::Painter` so every button is razor-sharp at any DPI
/// across Windows, Linux, and macOS without relying on emoji/symbol font coverage.
#[derive(Clone, Copy)]
enum BarIcon {
    Pin { pinned: bool },
    Shield { active: bool },
    ChevronLeft,
    ChevronRight,
    Minimize,
    Restore,
    Close,
}

/// Renders a flat borderless vector-icon button inside the classic RDP fullscreen connection bar.
fn flat_bar_icon_button(
    ui: &mut egui::Ui,
    icon: BarIcon,
    width: f32,
    hover_bg: Color32,
    tooltip: &str,
) -> egui::Response {
    let desired = Vec2::new(width, 20.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.hovered() || resp.is_pointer_button_down_on() {
        let bg = if resp.is_pointer_button_down_on() {
            hover_bg.linear_multiply(0.85)
        } else {
            hover_bg
        };
        ui.painter().rect_filled(rect, 3.0, bg);
    }

    let p = ui.painter();
    let c = rect.center();
    let fg = Color32::WHITE;
    let stroke = Stroke::new(1.3, fg);

    match icon {
        BarIcon::Pin { pinned } => {
            if pinned {
                // Vertical pushed-in pushpin (classic pinned state)
                p.line_segment(
                    [
                        Pos2::new(c.x - 3.5, c.y - 4.0),
                        Pos2::new(c.x + 3.5, c.y - 4.0),
                    ],
                    stroke,
                );
                p.rect_filled(
                    Rect::from_center_size(Pos2::new(c.x, c.y - 1.5), Vec2::new(4.5, 4.0)),
                    0.5,
                    fg,
                );
                p.line_segment(
                    [
                        Pos2::new(c.x - 4.0, c.y + 1.0),
                        Pos2::new(c.x + 4.0, c.y + 1.0),
                    ],
                    stroke,
                );
                p.line_segment(
                    [Pos2::new(c.x, c.y + 1.0), Pos2::new(c.x, c.y + 5.2)],
                    stroke,
                );
            } else {
                // Horizontal unpinned pushpin (auto-hide enabled)
                let muted = Stroke::new(1.2, Color32::from_rgba_unmultiplied(255, 255, 255, 195));
                p.line_segment(
                    [
                        Pos2::new(c.x - 4.2, c.y - 3.0),
                        Pos2::new(c.x - 4.2, c.y + 3.0),
                    ],
                    muted,
                );
                p.rect_stroke(
                    Rect::from_center_size(Pos2::new(c.x - 1.5, c.y), Vec2::new(4.0, 4.0)),
                    0.5,
                    muted,
                    egui::StrokeKind::Inside,
                );
                p.line_segment(
                    [
                        Pos2::new(c.x + 1.0, c.y - 3.5),
                        Pos2::new(c.x + 1.0, c.y + 3.5),
                    ],
                    muted,
                );
                p.line_segment(
                    [Pos2::new(c.x + 1.0, c.y), Pos2::new(c.x + 5.0, c.y)],
                    muted,
                );
            }
        }
        BarIcon::Shield { active } => {
            let col = if active {
                Color32::from_rgb(92, 240, 152)
            } else {
                Color32::from_rgba_unmultiplied(255, 255, 255, 195)
            };
            let s = Stroke::new(1.3, col);
            let pts = [
                Pos2::new(c.x, c.y - 5.0),
                Pos2::new(c.x + 4.2, c.y - 3.2),
                Pos2::new(c.x + 3.6, c.y + 1.5),
                Pos2::new(c.x, c.y + 5.0),
                Pos2::new(c.x - 3.6, c.y + 1.5),
                Pos2::new(c.x - 4.2, c.y - 3.2),
                Pos2::new(c.x, c.y - 5.0),
            ];
            if active {
                p.add(egui::Shape::convex_polygon(
                    pts[..6].to_vec(),
                    Color32::from_rgba_unmultiplied(72, 224, 136, 95),
                    s,
                ));
                // Tiny checkmark inside active shield
                p.line_segment(
                    [
                        Pos2::new(c.x - 1.8, c.y + 0.2),
                        Pos2::new(c.x - 0.3, c.y + 1.8),
                    ],
                    Stroke::new(1.3, Color32::WHITE),
                );
                p.line_segment(
                    [
                        Pos2::new(c.x - 0.3, c.y + 1.8),
                        Pos2::new(c.x + 2.2, c.y - 1.5),
                    ],
                    Stroke::new(1.3, Color32::WHITE),
                );
            } else {
                for seg in pts.windows(2) {
                    p.line_segment([seg[0], seg[1]], s);
                }
            }
        }
        BarIcon::ChevronLeft => {
            let s = Stroke::new(1.4, Color32::from_rgba_unmultiplied(255, 255, 255, 220));
            p.line_segment(
                [Pos2::new(c.x + 2.0, c.y - 3.5), Pos2::new(c.x - 2.0, c.y)],
                s,
            );
            p.line_segment(
                [Pos2::new(c.x - 2.0, c.y), Pos2::new(c.x + 2.0, c.y + 3.5)],
                s,
            );
        }
        BarIcon::ChevronRight => {
            let s = Stroke::new(1.4, Color32::from_rgba_unmultiplied(255, 255, 255, 220));
            p.line_segment(
                [Pos2::new(c.x - 2.0, c.y - 3.5), Pos2::new(c.x + 2.0, c.y)],
                s,
            );
            p.line_segment(
                [Pos2::new(c.x + 2.0, c.y), Pos2::new(c.x - 2.0, c.y + 3.5)],
                s,
            );
        }
        BarIcon::Minimize => {
            p.line_segment(
                [
                    Pos2::new(c.x - 4.5, c.y + 1.0),
                    Pos2::new(c.x + 4.5, c.y + 1.0),
                ],
                stroke,
            );
        }
        BarIcon::Restore => {
            // Classic Windows overlapping double-square restore icon
            let front = Rect::from_min_size(Pos2::new(c.x - 4.5, c.y - 2.5), Vec2::new(6.8, 6.8));
            p.rect_stroke(front, 0.5, stroke, egui::StrokeKind::Inside);
            // Back square top & right edges peeking behind
            p.line_segment(
                [
                    Pos2::new(c.x - 2.0, c.y - 4.5),
                    Pos2::new(c.x + 4.5, c.y - 4.5),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(c.x + 4.5, c.y - 4.5),
                    Pos2::new(c.x + 4.5, c.y + 2.0),
                ],
                stroke,
            );
        }
        BarIcon::Close => {
            let r = 3.8;
            p.line_segment(
                [Pos2::new(c.x - r, c.y - r), Pos2::new(c.x + r, c.y + r)],
                stroke,
            );
            p.line_segment(
                [Pos2::new(c.x + r, c.y - r), Pos2::new(c.x - r, c.y + r)],
                stroke,
            );
        }
    }

    resp.on_hover_text(tooltip)
}

#[allow(clippy::too_many_arguments)]
fn render_flat_connection_bar(
    ui: &egui::Ui,
    panel_rect: Rect,
    session: &mut ActiveSession,
    state: &SessionState,
    telemetry: &crate::session::SessionTelemetry,
    mic_status: &MicChannelStatus,
    connected_at: Option<Instant>,
    is_fullscreen: bool,
    show_diagnostics: &mut bool,
    protect_from_capture: bool,
    mask_addresses: bool,
    lock_configured: bool,
    snippets: &[CommandSnippet],
    actions: &mut Vec<ViewerAction>,
) -> bool {
    let ctx = ui.ctx();
    let drag_id = ui.make_persistent_id(("rustop_conn_bar_drag", session.id));
    let dragging_bar = ctx.dragged_id() == Some(drag_id);
    let menu_open = egui::Popup::is_any_open(ctx);
    let pointer_pos = ctx.input(|i| i.pointer.hover_pos());

    let bar_fill = Color32::from_rgb(30, 86, 155);
    let bar_border = Color32::from_rgb(72, 134, 210);
    let hover_light = Color32::from_rgba_unmultiplied(255, 255, 255, 44);
    let hover_close = Color32::from_rgb(206, 48, 48);

    // Compute flush-top horizontal position from `bar_x_ratio`
    let est_w = session.bar_last_width.clamp(110.0, panel_rect.width());
    let min_x = panel_rect.left();
    let max_x = (panel_rect.right() - est_w).max(min_x);
    let bar_x = min_x + (max_x - min_x) * session.bar_x_ratio.clamp(0.0, 1.0);

    // Classic mstsc.exe auto-hide: unpinned bar collapses to a sleek 3px top-edge sliver and
    // drops open immediately whenever the pointer touches the top edge of the screen.
    let force_open = session.pin_connection_bar
        || *state != SessionState::Connected
        || menu_open
        || dragging_bar;
    if force_open || pointer_pos.is_some_and(|p| p.y <= panel_rect.top() + 5.0) {
        session.bar_revealed = true;
    } else if session.bar_revealed {
        let still_near_bar = pointer_pos.is_some_and(|p| {
            p.y <= panel_rect.top() + 34.0 && p.x >= bar_x - 24.0 && p.x <= bar_x + est_w + 24.0
        });
        if !still_near_bar {
            session.bar_revealed = false;
        }
    }

    if !session.bar_revealed {
        // Sleek 3px top peek sliver showing where the auto-hidden connection bar lives
        let sliver_w = 148.0_f32.min(panel_rect.width());
        let sliver_max_x = (panel_rect.right() - sliver_w).max(min_x);
        let sliver_x = min_x + (sliver_max_x - min_x) * session.bar_x_ratio.clamp(0.0, 1.0);
        let sliver_rect = Rect::from_min_size(
            Pos2::new(sliver_x, panel_rect.top()),
            Vec2::new(sliver_w, 4.0),
        );
        let sliver_resp = egui::Area::new(ui.make_persistent_id("rustop_conn_bar_sliver"))
            .fixed_pos(sliver_rect.min)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                let (rect, resp) = ui.allocate_exact_size(sliver_rect.size(), Sense::click());
                ui.painter().rect_filled(
                    rect,
                    egui::CornerRadius {
                        nw: 0,
                        ne: 0,
                        sw: 3,
                        se: 3,
                    },
                    Color32::from_rgba_unmultiplied(46, 118, 205, 210),
                );
                if resp.hovered() || resp.clicked() {
                    session.bar_revealed = true;
                }
                resp
            });
        return sliver_resp.inner.hovered();
    }

    let mut over_control_button = false;
    let mut want_unmaximize = false;

    let area_resp = egui::Area::new(ui.make_persistent_id("rustop_flat_conn_bar"))
        .fixed_pos(Pos2::new(bar_x, panel_rect.top()))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            Frame::new()
                .fill(bar_fill)
                .stroke(Stroke::new(1.0, bar_border))
                .corner_radius(egui::CornerRadius {
                    nw: 0,
                    ne: 0,
                    sw: 5,
                    se: 5,
                })
                .inner_margin(egui::Margin {
                    left: 5,
                    right: 4,
                    top: 1,
                    bottom: 2,
                })
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(2.0, 0.0);
                    ui.horizontal(|ui| {
                        // 1. Pin / Unpin (classic mstsc.exe pushpin)
                        let pin_resp = flat_bar_icon_button(
                            ui,
                            BarIcon::Pin {
                                pinned: session.pin_connection_bar,
                            },
                            22.0,
                            hover_light,
                            if session.pin_connection_bar {
                                "Unpin connection bar (auto-hide)"
                            } else {
                                "Pin connection bar"
                            },
                        );
                        if pin_resp.hovered()
                            || pin_resp.clicked()
                            || pin_resp.is_pointer_button_down_on()
                        {
                            over_control_button = true;
                        }
                        if pin_resp.clicked() {
                            session.pin_connection_bar = !session.pin_connection_bar;
                        }

                        // 1b. Screen Capture Shield toggle (blacks out window from OBS/Discord/Zoom/screenshots)
                        let shield_resp = flat_bar_icon_button(
                            ui,
                            BarIcon::Shield {
                                active: protect_from_capture,
                            },
                            22.0,
                            hover_light,
                            if protect_from_capture {
                                "Screen Capture Protection: ON (Ctrl+Alt+P to disable)"
                            } else {
                                "Screen Capture Protection: OFF (Ctrl+Alt+P to black out from screensharing)"
                            },
                        );
                        if shield_resp.hovered()
                            || shield_resp.clicked()
                            || shield_resp.is_pointer_button_down_on()
                        {
                            over_control_button = true;
                        }
                        if shield_resp.clicked() {
                            actions.push(ViewerAction::ToggleCaptureProtection);
                        }

                        // 2. Draggable Title-Bar Grip + Lock Status + Hostname
                        let lock_col = if telemetry.tls_active {
                            Color32::from_rgb(108, 232, 152)
                        } else {
                            Color32::from_rgb(245, 204, 96)
                        };
                        let raw_title = if mask_addresses {
                            "Protected Host"
                        } else {
                            &session.title
                        };
                        let title_text = if session.bar_collapsed && raw_title.chars().count() > 16
                        {
                            let prefix: String = raw_title.chars().take(15).collect();
                            format!("{prefix}…")
                        } else {
                            raw_title.to_owned()
                        };
                        let font = egui::FontId::proportional(12.0);
                        let title_galley =
                            ui.painter()
                                .layout_no_wrap(title_text.clone(), font, Color32::WHITE);
                        let grip_w = (title_galley.size().x + 36.0).clamp(72.0, 260.0);
                        let (grip_rect, _) =
                            ui.allocate_exact_size(Vec2::new(grip_w, 20.0), Sense::hover());
                        let drag_resp = ui.interact(grip_rect, drag_id, Sense::click_and_drag());

                        if drag_resp.hovered() {
                            ui.painter().rect_filled(
                                grip_rect,
                                3.0,
                                Color32::from_rgba_unmultiplied(255, 255, 255, 22),
                            );
                        }
                        // Subtle 6-dot drag grip on the left
                        let dot_col = Color32::from_rgba_unmultiplied(255, 255, 255, 130);
                        let gx = grip_rect.left() + 5.0;
                        let cy = grip_rect.center().y;
                        for dx in [0.0, 3.5] {
                            for dy in [-3.5, 0.0, 3.5] {
                                ui.painter().circle_filled(
                                    Pos2::new(gx + dx, cy + dy),
                                    0.9,
                                    dot_col,
                                );
                            }
                        }
                        // Encryption status dot
                        ui.painter().circle_filled(
                            Pos2::new(grip_rect.left() + 16.5, cy),
                            3.2,
                            lock_col,
                        );
                        // Host title text
                        let text_pos = Pos2::new(
                            grip_rect.left() + 24.5,
                            cy - title_galley.size().y * 0.5,
                        );
                        ui.painter().galley(text_pos, title_galley, Color32::WHITE);

                        // Require a 5px drag deadzone before moving the bar so fast double-clicks
                        // with slight mouse jitter never shift the bar or cancel double-click!
                        let moved_past_deadzone = ctx.input(|i| {
                            match (i.pointer.press_origin(), i.pointer.interact_pos()) {
                                (Some(orig), Some(cur)) => orig.distance(cur) >= 5.0,
                                _ => false,
                            }
                        });
                        if drag_resp.dragged() && moved_past_deadzone {
                            ctx.set_cursor_icon(CursorIcon::Grabbing);
                            session.bar_last_click = None;
                            let travel = (panel_rect.width() - session.bar_last_width).max(1.0);
                            session.bar_x_ratio = (session.bar_x_ratio
                                + drag_resp.drag_delta().x / travel)
                                .clamp(0.0, 1.0);

                            // Title-bar drag-to-unmaximize: pulling down off the top edge exits
                            // Full Screen and immediately begins moving the restored window!
                            if is_fullscreen
                                && let Some(pos) = ctx.input(|i| i.pointer.interact_pos())
                            {
                                let pull_y = ctx
                                    .input(|i| i.pointer.press_origin())
                                    .map_or(pos.y - panel_rect.top(), |orig| pos.y - orig.y);
                                if pull_y > 26.0 || pos.y > panel_rect.top() + 40.0 {
                                    actions.push(ViewerAction::DragUnmaximize(pos));
                                }
                            }
                        } else if drag_resp.hovered() {
                            ctx.set_cursor_icon(CursorIcon::Grab);
                        }

                        // Classic Windows title-bar double-click exits Full Screen / unmaximizes
                        if drag_resp.double_clicked_by(egui::PointerButton::Primary) {
                            want_unmaximize = true;
                        }

                        drag_resp.on_hover_text(
                            "Drag left/right to move bar • Drag down or double-click anywhere on bar to restore window",
                        );

                        // 3. Shrink / Expand chevron
                        let shrink_resp = flat_bar_icon_button(
                            ui,
                            if session.bar_collapsed {
                                BarIcon::ChevronRight
                            } else {
                                BarIcon::ChevronLeft
                            },
                            18.0,
                            hover_light,
                            if session.bar_collapsed {
                                "Expand connection bar"
                            } else {
                                "Shrink connection bar"
                            },
                        );
                        if shrink_resp.hovered()
                            || shrink_resp.clicked()
                            || shrink_resp.is_pointer_button_down_on()
                        {
                            over_control_button = true;
                        }
                        if shrink_resp.clicked() {
                            session.bar_collapsed = !session.bar_collapsed;
                        }

                        if !session.bar_collapsed {
                            // Live red REC pill right in the fullscreen bar while recording
                            if let Some(secs) = session.recording_elapsed_secs() {
                                let rec_btn = egui::Button::new(
                                    RichText::new(format!("● REC {:02}:{:02}", secs / 60, secs % 60))
                                        .color(Color32::WHITE)
                                        .strong()
                                        .size(11.0),
                                )
                                .fill(Color32::from_rgb(198, 42, 42))
                                .min_size(Vec2::new(66.0, 20.0));
                                let rec_resp = ui
                                    .add(rec_btn)
                                    .on_hover_text("Stop & save clip recording (Ctrl+Alt+R)");
                                if rec_resp.hovered()
                                    || rec_resp.clicked()
                                    || rec_resp.is_pointer_button_down_on()
                                {
                                    over_control_button = true;
                                }
                                if rec_resp.clicked() {
                                    actions.push(ViewerAction::ToggleRecording);
                                }
                            }

                            // Live subtle Mic attention pill in fullscreen ONLY if mic is ON and needs attention
                            let mic_needs_attention = session.profile.local_resources.audio_recording
                                && match mic_status {
                                    MicChannelStatus::NoLocalMic | MicChannelStatus::Error(_) => true,
                                    MicChannelStatus::Requested => {
                                        *state == SessionState::Connected
                                            && connected_at
                                                .is_some_and(|t| t.elapsed() >= Duration::from_secs(5))
                                    }
                                    _ => false,
                                };
                            if mic_needs_attention {
                                let (pill_txt, pill_bg) = match mic_status {
                                    MicChannelStatus::NoLocalMic => {
                                        ("No Mic", Color32::from_rgb(185, 52, 52))
                                    }
                                    MicChannelStatus::Error(_) => {
                                        ("Mic !", Color32::from_rgb(185, 52, 52))
                                    }
                                    _ => ("Mic ?", Color32::from_rgb(186, 126, 28)),
                                };
                                let mic_pill = egui::Button::new(
                                    RichText::new(pill_txt)
                                        .color(Color32::WHITE)
                                        .strong()
                                        .size(11.0),
                                )
                                .fill(pill_bg)
                                .min_size(Vec2::new(48.0, 20.0));
                                let mic_resp = ui.add(mic_pill).on_hover_text(
                                    "Remote Windows has not opened the microphone channel yet — click to check / auto-enable",
                                );
                                if mic_resp.hovered()
                                    || mic_resp.clicked()
                                    || mic_resp.is_pointer_button_down_on()
                                {
                                    over_control_button = true;
                                }
                                if mic_resp.clicked() {
                                    actions.push(ViewerAction::OpenMicDiagnostics);
                                }
                            }

                            // 4. Compact Tools / Keys Menu (▾)
                            let default_visuals = ui.visuals().clone();
                            ui.scope(|ui| {
                                ui.visuals_mut().widgets.inactive.weak_bg_fill =
                                    Color32::TRANSPARENT;
                                ui.visuals_mut().widgets.inactive.bg_fill = Color32::TRANSPARENT;
                                ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::NONE;
                                ui.visuals_mut().widgets.hovered.weak_bg_fill = hover_light;
                                ui.visuals_mut().widgets.hovered.bg_fill = hover_light;
                                ui.visuals_mut().widgets.hovered.bg_stroke = Stroke::NONE;
                                ui.visuals_mut().widgets.open.weak_bg_fill = hover_light;
                                ui.visuals_mut().widgets.open.bg_fill = hover_light;
                                ui.visuals_mut().widgets.open.bg_stroke = Stroke::NONE;
                                let menu_resp = ui
                                    .menu_button(
                                        RichText::new("▾").color(Color32::WHITE).size(12.5),
                                        |ui| {
                                            *ui.visuals_mut() = default_visuals.clone();
                                            ui.label(RichText::new("Send Keys").weak().small());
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
                                            if ui.button("Task Manager (Ctrl+Shift+Esc)").clicked()
                                            {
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
                                            ui.label(RichText::new("Quick Tools").weak().small());
                                            if ui.button("Type Clipboard (Ctrl+Alt+V)").clicked() {
                                                actions.push(ViewerAction::TypeClipboard);
                                                ui.close();
                                            }
                                            ui.menu_button("Snippets ▸", |ui| {
                                                if snippets.is_empty() {
                                                    ui.label(RichText::new("No snippets yet").weak().small());
                                                } else {
                                                    for snip in snippets {
                                                        if ui
                                                            .button(&snip.name)
                                                            .on_hover_text(&snip.body)
                                                            .clicked()
                                                        {
                                                            actions.push(ViewerAction::RunSnippet(
                                                                snip.body.clone(),
                                                            ));
                                                            ui.close();
                                                        }
                                                    }
                                                }
                                                ui.separator();
                                                if ui.button("Manage Snippets...").clicked() {
                                                    actions.push(ViewerAction::OpenSnippetsManager);
                                                    ui.close();
                                                }
                                            });
                                            if ui.button("Copy Screenshot (Ctrl+Alt+S)").clicked() {
                                                actions.push(ViewerAction::CopyScreenshot);
                                                ui.close();
                                            }
                                            if ui.button("Save Screenshot (PNG)...").clicked() {
                                                actions.push(ViewerAction::SaveScreenshot);
                                                ui.close();
                                            }
                                            let rec_lbl = match session.recording_elapsed_secs() {
                                                Some(s) => format!(
                                                    "Stop Recording ({:02}:{:02}) (Ctrl+Alt+R)",
                                                    s / 60,
                                                    s % 60
                                                ),
                                                None => "Record Clip (Ctrl+Alt+R)".to_owned(),
                                            };
                                            if ui.button(rec_lbl).clicked() {
                                                actions.push(ViewerAction::ToggleRecording);
                                                ui.close();
                                            }
                                            if ui.button("Wall View (Ctrl+Alt+G)").clicked() {
                                                actions.push(ViewerAction::ToggleWallView);
                                                ui.close();
                                            }
                                            if ui.button("Quick Switch (Ctrl+Alt+K)").clicked() {
                                                actions.push(ViewerAction::OpenQuickSwitch);
                                                ui.close();
                                            }
                                            let mut mic_on =
                                                session.profile.local_resources.audio_recording;
                                            if ui
                                                .checkbox(
                                                    &mut mic_on,
                                                    "Microphone Passthrough (reconnects)",
                                                )
                                                .clicked()
                                            {
                                                actions.push(ViewerAction::ToggleMicrophone);
                                                ui.close();
                                            }
                                            if ui
                                                .button(format!(
                                                    "Check / Setup Remote Microphone ({})...",
                                                    mic_status.short_label()
                                                ))
                                                .clicked()
                                            {
                                                actions.push(ViewerAction::OpenMicDiagnostics);
                                                ui.close();
                                            }
                                            if lock_configured
                                                && ui.button("Lock Rustop (Ctrl+Alt+L)").clicked()
                                            {
                                                actions.push(ViewerAction::LockApp);
                                                ui.close();
                                            }
                                            ui.separator();
                                            ui.label(
                                                RichText::new("Display Scaling").weak().small(),
                                            );
                                            for mode in [
                                                ScalingMode::DynamicResize,
                                                ScalingMode::FitToWindow,
                                                ScalingMode::NativeOneToOne,
                                            ] {
                                                if ui
                                                    .selectable_label(
                                                        session.scaling_mode == mode,
                                                        mode.label(),
                                                    )
                                                    .clicked()
                                                {
                                                    session.scaling_mode = mode;
                                                    ui.close();
                                                }
                                            }
                                            ui.separator();
                                            ui.label(RichText::new("Privacy").weak().small());
                                            let mut cap_on = protect_from_capture;
                                            if ui
                                                .checkbox(
                                                    &mut cap_on,
                                                    "Block Screen Capture (Ctrl+Alt+P)",
                                                )
                                                .clicked()
                                            {
                                                actions.push(ViewerAction::ToggleCaptureProtection);
                                                ui.close();
                                            }
                                            let mut mask_on = mask_addresses;
                                            if ui
                                                .checkbox(&mut mask_on, "Mask IP / Hostname")
                                                .clicked()
                                            {
                                                actions.push(ViewerAction::ToggleMaskAddresses);
                                                ui.close();
                                            }
                                            ui.separator();
                                            if ui
                                                .checkbox(show_diagnostics, "Session Diagnostics")
                                                .clicked()
                                            {
                                                ui.close();
                                            }
                                            if *state == SessionState::Connected {
                                                ui.separator();
                                                let stats = match telemetry.average_rtt_ms {
                                                    Some(rtt) => format!(
                                                        "{rtt} ms • {:.0} fps • {}",
                                                        telemetry.fps,
                                                        if telemetry.tls_active {
                                                            "TLS"
                                                        } else {
                                                            "RDP"
                                                        }
                                                    ),
                                                    None => format!(
                                                        "{:.0} fps • {}",
                                                        telemetry.fps,
                                                        if telemetry.tls_active {
                                                            "TLS"
                                                        } else {
                                                            "RDP"
                                                        }
                                                    ),
                                                };
                                                ui.label(RichText::new(stats).weak().small());
                                            }
                                        },
                                    )
                                    .response;
                                if menu_resp.hovered()
                                    || menu_resp.clicked()
                                    || menu_resp.is_pointer_button_down_on()
                                {
                                    over_control_button = true;
                                }
                                menu_resp.on_hover_text("Keys, Scaling, Screenshot & Diagnostics");
                            });

                            // 5. Classic Windows Caption Controls: Minimize, Restore, Close
                            let min_resp = flat_bar_icon_button(
                                ui,
                                BarIcon::Minimize,
                                24.0,
                                hover_light,
                                "Minimize",
                            );
                            if min_resp.hovered()
                                || min_resp.clicked()
                                || min_resp.is_pointer_button_down_on()
                            {
                                over_control_button = true;
                            }
                            if min_resp.clicked() {
                                actions.push(ViewerAction::Minimize);
                            }

                            let restore_resp = flat_bar_icon_button(
                                ui,
                                BarIcon::Restore,
                                24.0,
                                hover_light,
                                "Restore Down (Ctrl+Alt+Enter)",
                            );
                            if restore_resp.hovered()
                                || restore_resp.clicked()
                                || restore_resp.is_pointer_button_down_on()
                            {
                                over_control_button = true;
                            }
                            if restore_resp.clicked() {
                                actions.push(ViewerAction::ToggleFullscreen);
                            }
                        }

                        // Close / Disconnect button (always accessible even when shrunk)
                        let close_resp = flat_bar_icon_button(
                            ui,
                            BarIcon::Close,
                            24.0,
                            hover_close,
                            "Disconnect session",
                        );
                        if close_resp.hovered()
                            || close_resp.clicked()
                            || close_resp.is_pointer_button_down_on()
                        {
                            over_control_button = true;
                        }
                        if close_resp.clicked() {
                            actions.push(ViewerAction::Disconnect);
                        }
                    });
                });
        });

    let bar_rect = area_resp.response.rect;
    session.bar_last_width = bar_rect.width().max(80.0);

    // Windows-native double-click anywhere on the non-button surface of the fullscreen bar
    // (title grip, margins, borders, or spacing) immediately unmaximizes / restores the window.
    if over_control_button || menu_open {
        session.bar_last_click = None;
    } else {
        let primary_pressed = ctx.input(|i| i.pointer.button_pressed(egui::PointerButton::Primary));
        let primary_dbl = ctx.input(|i| {
            i.pointer
                .button_double_clicked(egui::PointerButton::Primary)
        });
        let active_pos = ctx.input(|i| i.pointer.interact_pos().or(i.pointer.hover_pos()));

        if let Some(pos) = active_pos
            && bar_rect.contains(pos)
        {
            if primary_pressed {
                let now = Instant::now();
                let is_second_click = session.bar_last_click.is_some_and(|(prev_t, prev_pos)| {
                    now.duration_since(prev_t) <= Duration::from_millis(500)
                        && pos.distance(prev_pos) <= 12.0
                });
                if is_second_click {
                    session.bar_last_click = None;
                    want_unmaximize = true;
                } else {
                    session.bar_last_click = Some((now, pos));
                }
            } else if primary_dbl {
                session.bar_last_click = None;
                want_unmaximize = true;
            }
        } else if primary_pressed {
            session.bar_last_click = None;
        }
    }

    if want_unmaximize && is_fullscreen {
        session.bar_last_click = None;
        session.release_all_input();
        if !actions
            .iter()
            .any(|a| matches!(a, ViewerAction::ToggleFullscreen))
        {
            actions.push(ViewerAction::ToggleFullscreen);
        }
    }

    area_resp.response.contains_pointer() || dragging_bar || menu_open
}

fn render_status_overlay(
    ui: &egui::Ui,
    panel_rect: Rect,
    title: &str,
    state: &SessionState,
    auto_reconnect_info: Option<(u32, u32, u64)>,
    reboot_watch_secs: Option<u64>,
    actions: &mut Vec<ViewerAction>,
) {
    egui::Area::new(ui.make_persistent_id("rustop_session_overlay"))
        .fixed_pos(panel_rect.center() - Vec2::new(205.0, 112.0))
        .order(egui::Order::Middle)
        .show(ui.ctx(), |ui| {
            Frame::new()
                .fill(Color32::from_rgba_unmultiplied(24, 28, 36, 244))
                .stroke(Stroke::new(1.0, Color32::from_rgb(70, 82, 102)))
                .corner_radius(10.0)
                .inner_margin(egui::Margin::same(20))
                .show(ui, |ui| {
                    ui.set_width(390.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(title)
                                .color(Color32::WHITE)
                                .strong()
                                .size(16.0),
                        );
                        ui.add_space(8.0);
                        match state {
                            SessionState::Connecting
                            | SessionState::Authenticating
                            | SessionState::Reconnecting { .. } => {
                                ui.spinner();
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(state.label())
                                        .color(Color32::from_rgb(185, 205, 235))
                                        .size(13.0),
                                );
                                ui.add_space(12.0);
                                if ui.button("Cancel").clicked() {
                                    actions.push(ViewerAction::Disconnect);
                                }
                            }
                            SessionState::Disconnected(msg) | SessionState::Failed(msg) => {
                                let col = if matches!(state, SessionState::Failed(_)) {
                                    Color32::from_rgb(240, 105, 105)
                                } else {
                                    Color32::from_rgb(200, 210, 225)
                                };
                                ui.label(RichText::new(msg).color(col).size(12.0));
                                if let Some(elapsed) = reboot_watch_secs {
                                    ui.add_space(10.0);
                                    ui.spinner();
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "Waiting for server to come back online... ({elapsed}s)"
                                        ))
                                        .color(Color32::from_rgb(95, 225, 150))
                                        .strong()
                                        .size(12.5),
                                    );
                                    ui.add_space(12.0);
                                    ui.horizontal(|ui| {
                                        if ui.button("Reconnect Now").clicked() {
                                            actions.push(ViewerAction::Reconnect);
                                        }
                                        if ui.button("Cancel Watch").clicked() {
                                            actions.push(ViewerAction::CancelRebootWatch);
                                        }
                                        if ui.button("Launcher").clicked() {
                                            actions.push(ViewerAction::BackToLauncher);
                                        }
                                    });
                                } else if let Some((attempt, max_attempts, secs_left)) =
                                    auto_reconnect_info
                                {
                                    ui.add_space(10.0);
                                    ui.spinner();
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "Reconnecting in {secs_left}s (attempt {attempt}/{max_attempts})..."
                                        ))
                                        .color(Color32::from_rgb(120, 195, 255))
                                        .strong()
                                        .size(12.5),
                                    );
                                    ui.add_space(12.0);
                                    ui.horizontal(|ui| {
                                        if ui.button("Reconnect Now").clicked() {
                                            actions.push(ViewerAction::Reconnect);
                                        }
                                        if ui.button("Cancel").clicked() {
                                            actions.push(ViewerAction::CancelAutoReconnect);
                                        }
                                        if ui.button("Launcher").clicked() {
                                            actions.push(ViewerAction::BackToLauncher);
                                        }
                                    });
                                } else {
                                    ui.add_space(14.0);
                                    ui.horizontal(|ui| {
                                        if ui.button("Reconnect").clicked() {
                                            actions.push(ViewerAction::Reconnect);
                                        }
                                        if ui
                                            .button("Wait for Reboot")
                                            .on_hover_text(
                                                "Poll every 3s and auto-reconnect the instant this server comes back online",
                                            )
                                            .clicked()
                                        {
                                            actions.push(ViewerAction::WaitForReboot);
                                        }
                                        if ui.button("Launcher").clicked() {
                                            actions.push(ViewerAction::BackToLauncher);
                                        }
                                    });
                                }
                            }
                            SessionState::Connected => {}
                        }
                    });
                });
        });
}

fn render_viewer_toast(ui: &egui::Ui, panel_rect: Rect, ok: bool, msg: &str) {
    let accent = if ok {
        Color32::from_rgb(72, 215, 138)
    } else {
        Color32::from_rgb(240, 108, 108)
    };
    egui::Area::new(ui.make_persistent_id("rustop_viewer_toast"))
        .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -16.0))
        .constrain_to(panel_rect)
        .order(egui::Order::Foreground)
        .interactable(false)
        .show(ui.ctx(), |ui| {
            Frame::new()
                .fill(Color32::from_rgba_unmultiplied(20, 24, 32, 238))
                .stroke(Stroke::new(1.0, accent))
                .corner_radius(6.0)
                .inner_margin(egui::Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("●").color(accent).size(10.0));
                        ui.label(RichText::new(msg).color(Color32::WHITE).size(12.5));
                    });
                });
        });
}

#[allow(clippy::too_many_arguments)]
fn forward_session_input(
    ctx: &egui::Context,
    session: &mut ActiveSession,
    canvas_rect: Rect,
    fb_w: u16,
    fb_h: u16,
    is_fullscreen: bool,
    hook_events: Vec<HookKeyEvent>,
    actions: &mut Vec<ViewerAction>,
) {
    let forward_win = match session.profile.local_resources.keyboard_hook {
        KeyboardHookMode::OnRemoteComputer => true,
        KeyboardHookMode::OnlyWhenFullscreen => is_fullscreen,
        KeyboardHookMode::OnThisComputer => false,
    };

    let (modifiers, raw_events) = ctx.input(|i| (i.modifiers, i.events.clone()));
    let typing_active = session.is_typing();

    // Pause local modifier/keyboard forwarding while "Paste as Keystrokes" is typing so
    // lingering Ctrl+Alt fingers from `Ctrl+Alt+V` never corrupt the typed text!
    if !typing_active {
        // Synchronize modifier keys (Ctrl / Shift / Alt / Win) BEFORE draining OS hook events
        // so rapid chords (e.g. fast Alt+Tab or Ctrl+V) aren't prematurely released on the same frame.
        let mod_ops = session
            .modifiers_held
            .sync_from_egui(modifiers, forward_win);
        if !mod_ops.is_empty() {
            session.send_operations(mod_ops);
        }

        // Forward OS-hook-captured shortcuts (Alt+Tab, Win / Win+*, Alt+F4, Ctrl+Shift+Esc, Ctrl+C/V/X)
        for hev in hook_events {
            let mut ops = Vec::with_capacity(4);
            if hev.pressed {
                if hev.ctrl_down && !session.modifiers_held.ctrl {
                    session.modifiers_held.ctrl = true;
                    ops.push(Operation::KeyPressed(SCANCODE_LCTRL));
                }
                if hev.shift_down && !session.modifiers_held.shift {
                    session.modifiers_held.shift = true;
                    ops.push(Operation::KeyPressed(SCANCODE_LSHIFT));
                }
                if hev.alt_down && !session.modifiers_held.alt {
                    session.modifiers_held.alt = true;
                    ops.push(Operation::KeyPressed(SCANCODE_LALT));
                }
                ops.push(Operation::KeyPressed(hev.scancode));
            } else {
                ops.push(Operation::KeyReleased(hev.scancode));
            }
            session.send_operations(ops);
        }
    }

    for ev in raw_events {
        match ev {
            egui::Event::PointerMoved(pos) => {
                if let Some((rx, ry)) = map_canvas_pos(pos, canvas_rect, fb_w, fb_h) {
                    session.send_mouse_move(rx, ry);
                }
            }
            egui::Event::PointerButton {
                pos,
                button,
                pressed,
                ..
            } => {
                if let Some((rx, ry)) = map_canvas_pos(pos, canvas_rect, fb_w, fb_h) {
                    session.send_mouse_move(rx, ry);
                    let mb = match button {
                        egui::PointerButton::Primary => MouseButton::Left,
                        egui::PointerButton::Secondary => MouseButton::Right,
                        egui::PointerButton::Middle => MouseButton::Middle,
                        egui::PointerButton::Extra1 => MouseButton::X1,
                        egui::PointerButton::Extra2 => MouseButton::X2,
                    };
                    session.send_mouse_button(mb, pressed);
                }
            }
            egui::Event::MouseWheel { unit, delta, .. } => {
                // Convert egui scroll deltas into native Windows RDP WHEEL_DELTA units (120 per notch).
                // On Windows, winit divides WM_MOUSEWHEEL by 120.0 -> LineDelta, so `* 120.0`
                // restores the exact 1:1 native mouse wheel and Precision Touchpad delta!
                let scale = match unit {
                    egui::MouseWheelUnit::Line => 120.0,
                    egui::MouseWheelUnit::Point => 4.0,
                    egui::MouseWheelUnit::Page => 240.0,
                };
                if delta.y.abs() > 1e-4 {
                    session.send_wheel_fractional(false, delta.y * scale);
                }
                if delta.x.abs() > 1e-4 {
                    // Windows RDP horizontal wheel uses positive = right, opposite of winit/egui delta.x
                    session.send_wheel_fractional(true, -delta.x * scale);
                }
            }
            egui::Event::Key {
                key,
                physical_key,
                pressed,
                modifiers: ev_mods,
                ..
            } => {
                // Pressing Escape during "Paste as Keystrokes" immediately aborts typing
                if typing_active {
                    if pressed && key == egui::Key::Escape {
                        session.cancel_typing();
                    }
                    continue;
                }
                // Local Rustop hotkeys (Ctrl+Alt+<key>)
                if pressed && ev_mods.ctrl && ev_mods.alt {
                    match key {
                        egui::Key::Enter => {
                            actions.push(ViewerAction::ToggleFullscreen);
                            continue;
                        }
                        egui::Key::P => {
                            actions.push(ViewerAction::ToggleCaptureProtection);
                            continue;
                        }
                        egui::Key::S => {
                            actions.push(ViewerAction::CopyScreenshot);
                            continue;
                        }
                        egui::Key::V => {
                            actions.push(ViewerAction::TypeClipboard);
                            continue;
                        }
                        egui::Key::K => {
                            actions.push(ViewerAction::OpenQuickSwitch);
                            continue;
                        }
                        egui::Key::L => {
                            actions.push(ViewerAction::LockApp);
                            continue;
                        }
                        egui::Key::G => {
                            actions.push(ViewerAction::ToggleWallView);
                            continue;
                        }
                        egui::Key::R => {
                            actions.push(ViewerAction::ToggleRecording);
                            continue;
                        }
                        _ => {}
                    }
                }
                let effective = physical_key.unwrap_or(key);
                if let Some(scancode) = egui_key_to_scancode(effective) {
                    let op = if pressed {
                        Operation::KeyPressed(scancode)
                    } else {
                        Operation::KeyReleased(scancode)
                    };
                    session.send_operations([op]);
                }
            }
            // Cross-platform clipboard shortcut forwarding (handles egui-winit's Event::Copy/Cut/Paste
            // interception on macOS/Linux and as a fallback on Windows so Ctrl+C/V/X and Cmd+C/V/X
            // always reach the remote desktop!).
            egui::Event::Copy if !typing_active => send_clipboard_shortcut(session, SCANCODE_C),
            egui::Event::Cut if !typing_active => send_clipboard_shortcut(session, SCANCODE_X),
            egui::Event::Paste(_) | egui::Event::PasteImage(_) if !typing_active => {
                send_clipboard_shortcut(session, SCANCODE_V);
            }
            egui::Event::Text(text) if !typing_active => {
                // Forward non-ASCII / IME Unicode characters cleanly (ASCII is already sent via scancodes)
                let unicode_ops: Vec<Operation> = text
                    .chars()
                    .filter(|c| !c.is_ascii())
                    .flat_map(|c| {
                        [
                            Operation::UnicodeKeyPressed(c),
                            Operation::UnicodeKeyReleased(c),
                        ]
                    })
                    .collect();
                if !unicode_ops.is_empty() {
                    session.send_operations(unicode_ops);
                }
            }
            _ => {}
        }
    }
}

fn send_clipboard_shortcut(session: &mut ActiveSession, key: ironrdp::input::Scancode) {
    if session.modifiers_held.ctrl {
        session.send_operations([Operation::KeyPressed(key), Operation::KeyReleased(key)]);
    } else {
        // e.g. macOS Cmd+C / Cmd+V / Cmd+X -> synthesize Ctrl+<key> on remote Windows host
        session.send_operations([
            Operation::KeyPressed(SCANCODE_LCTRL),
            Operation::KeyPressed(key),
            Operation::KeyReleased(key),
            Operation::KeyReleased(SCANCODE_LCTRL),
        ]);
    }
}

fn map_canvas_pos(pos: Pos2, canvas_rect: Rect, fb_w: u16, fb_h: u16) -> Option<(u16, u16)> {
    if !canvas_rect.contains(pos) || canvas_rect.width() <= 0.0 || canvas_rect.height() <= 0.0 {
        return None;
    }
    let nx = ((pos.x - canvas_rect.left()) / canvas_rect.width()).clamp(0.0, 1.0);
    let ny = ((pos.y - canvas_rect.top()) / canvas_rect.height()).clamp(0.0, 1.0);
    let rx = (nx * f32::from(fb_w.saturating_sub(1))).round() as u16;
    let ry = (ny * f32::from(fb_h.saturating_sub(1))).round() as u16;
    Some((rx, ry))
}
