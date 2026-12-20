use egui::{
    Align, Color32, ColorImage, CursorIcon, Frame, Layout, Pos2, Rect, RichText, Sense, Stroke,
    TextureOptions, Vec2,
};
use ironrdp::input::{MouseButton, Operation};

use crate::keymap::{
    combo_alt_f4, combo_alt_tab, combo_ctrl_alt_del, combo_print_screen, combo_task_manager,
    combo_win_key, egui_key_to_scancode,
};
use crate::profile::{KeyboardHookMode, ScalingMode};
use crate::session::{ActiveSession, RemotePointer, SessionState};

/// Actions emitted by an active RDP viewer back to `RustopApp`.
pub enum ViewerAction {
    ToggleFullscreen,
    Disconnect,
    Reconnect,
    BackToLauncher,
    SaveScreenshot,
}

/// Renders the active RDP session canvas, floating connection bar, input forwarding, and optional diagnostics drawer.
pub fn show_session_viewer(
    ui: &mut egui::Ui,
    session: &mut ActiveSession,
    is_fullscreen: bool,
    show_diagnostics: &mut bool,
) -> Vec<ViewerAction> {
    let mut actions = Vec::new();
    let ctx = ui.ctx().clone();

    session.poll_platform_hooks();
    session.flush_pending_resize();

    // Release all remote held keys if the OS window loses focus (prevents stuck Ctrl/Alt/Shift!)
    let window_focused = ctx.input(|i| i.focused);
    if !window_focused {
        session.release_all_input();
    }

    // Snapshot lightweight shared metadata & upload GPU texture only when a new frame arrived
    let (state, fb_w, fb_h, telemetry, pointer_hidden, logs_snapshot) = {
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
            matches!(st.pointer, RemotePointer::Hidden),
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
                        "TLS: {}  |  Kerberos: {}  |  Frames: {}",
                        if telemetry.tls_active { "Yes" } else { "No" },
                        if telemetry.kerberos_active {
                            "Yes"
                        } else {
                            "No"
                        },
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
                        for line in &logs_snapshot {
                            ui.monospace(RichText::new(line).size(11.5));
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
            let interact_rect = if session.scaling_mode == ScalingMode::NativeOneToOne {
                let mut drawn_rect = canvas_rect;
                egui::ScrollArea::both().show(ui, |ui| {
                    let (resp, painter) =
                        ui.allocate_painter(canvas_rect.size(), Sense::click_and_drag());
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
                let resp = ui.allocate_rect(panel_rect, Sense::click_and_drag());
                if let Some(tex) = &session.texture {
                    ui.painter().image(
                        tex.id(),
                        canvas_rect,
                        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                        Color32::WHITE,
                    );
                }
                if resp.hovered() && pointer_hidden && state == SessionState::Connected {
                    ctx.set_cursor_icon(CursorIcon::None);
                }
                canvas_rect
            };

            // Check whether pointer is near top edge to reveal auto-hidden connection bar
            let pointer_pos = ctx.input(|i| i.pointer.hover_pos());
            let near_top = pointer_pos.is_some_and(|p| p.y <= panel_rect.top() + 44.0);
            let show_bar = session.show_connection_bar
                && (session.pin_connection_bar
                    || !is_fullscreen
                    || near_top
                    || state != SessionState::Connected);

            let bar_hovered = if show_bar {
                render_floating_connection_bar(
                    ui,
                    panel_rect,
                    session,
                    &state,
                    &telemetry,
                    is_fullscreen,
                    show_diagnostics,
                    &mut actions,
                )
            } else {
                false
            };

            // Forward keyboard & mouse events to the remote host when connected and not interacting with bar/modals
            let modal_open = ctx.egui_wants_keyboard_input();
            if state == SessionState::Connected && window_focused && !bar_hovered && !modal_open {
                forward_session_input(
                    &ctx,
                    session,
                    interact_rect,
                    fb_w,
                    fb_h,
                    is_fullscreen,
                    &mut actions,
                );
            }

            // Status overlay when Connecting, Authenticating, Reconnecting, Disconnected, or Failed
            if state != SessionState::Connected {
                render_status_overlay(ui, panel_rect, &session.title, &state, &mut actions);
            }
        });

    actions
}

#[allow(clippy::too_many_arguments)]
fn render_floating_connection_bar(
    ui: &egui::Ui,
    panel_rect: Rect,
    session: &mut ActiveSession,
    state: &SessionState,
    telemetry: &crate::session::SessionTelemetry,
    is_fullscreen: bool,
    show_diagnostics: &mut bool,
    actions: &mut Vec<ViewerAction>,
) -> bool {
    let ctx = ui.ctx();
    let bar_pos = Pos2::new(panel_rect.center().x, panel_rect.top() + 8.0);
    let area_resp = egui::Area::new(ui.make_persistent_id("rustop_floating_conn_bar"))
        .anchor(
            egui::Align2::CENTER_TOP,
            Vec2::new(0.0, bar_pos.y - panel_rect.top()),
        )
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            Frame::new()
                .fill(Color32::from_rgba_unmultiplied(24, 30, 42, 238))
                .stroke(Stroke::new(1.0, Color32::from_rgb(66, 128, 220)))
                .corner_radius(8.0)
                .inner_margin(egui::Margin::symmetric(10, 5))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        // Pin toggle (classic mstsc.exe pin button!)
                        let pin_text = if session.pin_connection_bar {
                            "📌"
                        } else {
                            "📍"
                        };
                        if ui
                            .small_button(pin_text)
                            .on_hover_text(if session.pin_connection_bar {
                                "Unpin connection bar (auto-hide in fullscreen)"
                            } else {
                                "Pin connection bar"
                            })
                            .clicked()
                        {
                            session.pin_connection_bar = !session.pin_connection_bar;
                        }

                        // Security lock indicator
                        let lock_col = if telemetry.tls_active {
                            Color32::from_rgb(76, 200, 125)
                        } else {
                            Color32::from_rgb(230, 185, 70)
                        };
                        ui.label(RichText::new("🔒").color(lock_col)).on_hover_text(
                            if telemetry.tls_active {
                                "Encrypted TLS / NLA RDP connection"
                            } else {
                                "Connecting / Standard RDP security"
                            },
                        );

                        // Host title
                        ui.label(
                            RichText::new(&session.title)
                                .color(Color32::WHITE)
                                .strong()
                                .size(12.5),
                        );

                        // Live RTT / FPS badge
                        if *state == SessionState::Connected {
                            let stats = match telemetry.average_rtt_ms {
                                Some(rtt) => format!("{rtt} ms • {:.0} fps", telemetry.fps),
                                None => format!("{:.0} fps", telemetry.fps),
                            };
                            ui.label(
                                RichText::new(stats)
                                    .color(Color32::from_rgb(160, 185, 220))
                                    .size(11.0),
                            );
                        }

                        ui.separator();

                        // Special key combos menu
                        ui.menu_button(
                            RichText::new("Keys ▾").color(Color32::WHITE).size(12.0),
                            |ui| {
                                if ui.button("Send Ctrl+Alt+Del").clicked() {
                                    session.send_operations(combo_ctrl_alt_del());
                                    ui.close();
                                }
                                if ui.button("Send Windows Key").clicked() {
                                    session.send_operations(combo_win_key());
                                    ui.close();
                                }
                                if ui.button("Send Alt+Tab").clicked() {
                                    session.send_operations(combo_alt_tab());
                                    ui.close();
                                }
                                if ui.button("Task Manager (Ctrl+Shift+Esc)").clicked() {
                                    session.send_operations(combo_task_manager());
                                    ui.close();
                                }
                                if ui.button("Send Alt+F4").clicked() {
                                    session.send_operations(combo_alt_f4());
                                    ui.close();
                                }
                                if ui.button("Send PrintScreen").clicked() {
                                    session.send_operations(combo_print_screen());
                                    ui.close();
                                }
                            },
                        );

                        // Scaling mode switcher
                        if ui
                            .small_button(
                                RichText::new(session.scaling_mode.label())
                                    .color(Color32::WHITE)
                                    .size(11.5),
                            )
                            .on_hover_text("Cycle scaling mode (Dynamic Resize / Fit Window / 1:1)")
                            .clicked()
                        {
                            session.scaling_mode = match session.scaling_mode {
                                ScalingMode::DynamicResize => ScalingMode::FitToWindow,
                                ScalingMode::FitToWindow => ScalingMode::NativeOneToOne,
                                ScalingMode::NativeOneToOne => ScalingMode::DynamicResize,
                            };
                        }

                        // Screenshot PNG
                        if ui
                            .small_button(RichText::new("Shot").color(Color32::WHITE).size(11.5))
                            .on_hover_text("Save remote desktop screenshot as PNG")
                            .clicked()
                        {
                            actions.push(ViewerAction::SaveScreenshot);
                        }

                        // Diagnostics drawer toggle
                        let diag_col = if *show_diagnostics {
                            Color32::from_rgb(100, 180, 255)
                        } else {
                            Color32::WHITE
                        };
                        if ui
                            .small_button(RichText::new("Info").color(diag_col).size(11.5))
                            .on_hover_text("Toggle live session diagnostics & logs")
                            .clicked()
                        {
                            *show_diagnostics = !*show_diagnostics;
                        }

                        // Fullscreen toggle (classic Ctrl+Alt+Enter / Ctrl+Alt+Break)
                        let fs_label = if is_fullscreen { "Restore" } else { "Full" };
                        if ui
                            .small_button(RichText::new(fs_label).color(Color32::WHITE).size(11.5))
                            .on_hover_text("Toggle full screen (Ctrl+Alt+Enter)")
                            .clicked()
                        {
                            actions.push(ViewerAction::ToggleFullscreen);
                        }

                        // Disconnect button
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("×").color(Color32::WHITE).strong().size(13.0),
                                )
                                .fill(Color32::from_rgb(195, 55, 55)),
                            )
                            .on_hover_text("Disconnect session")
                            .clicked()
                        {
                            actions.push(ViewerAction::Disconnect);
                        }
                    });
                });
        });

    area_resp.response.hovered()
}

fn render_status_overlay(
    ui: &egui::Ui,
    panel_rect: Rect,
    title: &str,
    state: &SessionState,
    actions: &mut Vec<ViewerAction>,
) {
    egui::Area::new(ui.make_persistent_id("rustop_session_overlay"))
        .fixed_pos(panel_rect.center() - Vec2::new(200.0, 95.0))
        .order(egui::Order::Foreground)
        .show(ui.ctx(), |ui| {
            Frame::new()
                .fill(Color32::from_rgba_unmultiplied(24, 28, 36, 244))
                .stroke(Stroke::new(1.0, Color32::from_rgb(70, 82, 102)))
                .corner_radius(10.0)
                .inner_margin(egui::Margin::same(20))
                .show(ui, |ui| {
                    ui.set_width(380.0);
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
                                ui.label(RichText::new(msg).color(col).size(12.5));
                                ui.add_space(14.0);
                                ui.horizontal(|ui| {
                                    if ui.button("Reconnect").clicked() {
                                        actions.push(ViewerAction::Reconnect);
                                    }
                                    if ui.button("Back to Launcher").clicked() {
                                        actions.push(ViewerAction::BackToLauncher);
                                    }
                                });
                            }
                            SessionState::Connected => {}
                        }
                    });
                });
        });
}

fn forward_session_input(
    ctx: &egui::Context,
    session: &mut ActiveSession,
    canvas_rect: Rect,
    fb_w: u16,
    fb_h: u16,
    is_fullscreen: bool,
    actions: &mut Vec<ViewerAction>,
) {
    let forward_win = match session.profile.local_resources.keyboard_hook {
        KeyboardHookMode::OnRemoteComputer => true,
        KeyboardHookMode::OnlyWhenFullscreen => is_fullscreen,
        KeyboardHookMode::OnThisComputer => false,
    };

    let (modifiers, raw_events) = ctx.input(|i| (i.modifiers, i.events.clone()));

    // Synchronize modifier keys (Ctrl / Shift / Alt / Win)
    let mod_ops = session
        .modifiers_held
        .sync_from_egui(modifiers, forward_win);
    if !mod_ops.is_empty() {
        session.send_operations(mod_ops);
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
            egui::Event::MouseWheel { delta, .. } => {
                if delta.y.abs() > 0.01 {
                    let units =
                        (delta.y.signum() * (delta.y.abs() / 24.0).clamp(1.0, 6.0)).round() as i16;
                    session.send_wheel(false, units);
                }
                if delta.x.abs() > 0.01 {
                    let units =
                        (delta.x.signum() * (delta.x.abs() / 24.0).clamp(1.0, 6.0)).round() as i16;
                    session.send_wheel(true, units);
                }
            }
            egui::Event::Key {
                key,
                physical_key,
                pressed,
                modifiers: ev_mods,
                ..
            } => {
                // Classic mstsc.exe fullscreen toggle shortcut: Ctrl+Alt+Enter
                if pressed && ev_mods.ctrl && ev_mods.alt && key == egui::Key::Enter {
                    actions.push(ViewerAction::ToggleFullscreen);
                    continue;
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
            egui::Event::Text(text) => {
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
