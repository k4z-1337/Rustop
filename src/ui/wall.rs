//! Live Multi-Session Thumbnail Wall View ("Mission Control" Grid, `Ctrl+Alt+G`).
//!
//! Displays live-updating GPU previews of every open RDP session side-by-side with RTT/FPS/REC
//! badges. Clicking any tile immediately focuses that remote desktop session.

use egui::{Align, Color32, Frame, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use uuid::Uuid;

use crate::session::{ActiveSession, SessionState};

/// Actions emitted by the Live Multi-Session Wall View back to `RustopApp`.
pub enum WallAction {
    OpenSession(Uuid),
    ReconnectSession(Uuid),
    CloseSession(Uuid),
    NewConnection,
}

/// Renders the responsive live thumbnail grid across all active `sessions`.
pub fn show_wall_view(
    ui: &mut egui::Ui,
    sessions: &mut [ActiveSession],
    mask_addresses: bool,
) -> Vec<WallAction> {
    let mut actions = Vec::new();
    let ctx = ui.ctx().clone();

    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(Color32::from_rgb(15, 18, 24))
                .inner_margin(Margin::same(14)),
        )
        .show(ui, |ui| {
            // Header bar
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Live Wall View ({} active)", sessions.len()))
                        .color(Color32::WHITE)
                        .strong()
                        .size(15.0),
                );
                ui.label(
                    RichText::new("Click any desktop to take control • Ctrl+Alt+G to toggle")
                        .color(Color32::from_rgb(145, 160, 182))
                        .size(11.5),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("+ New Connection").clicked() {
                        actions.push(WallAction::NewConnection);
                    }
                });
            });
            ui.add_space(10.0);

            if sessions.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.label(
                        RichText::new(
                            "No active sessions open. Click '+ New Connection' to connect.",
                        )
                        .color(Color32::from_rgb(165, 175, 195))
                        .size(14.0),
                    );
                });
                return;
            }

            let count = sessions.len();
            let cols: usize = match count {
                1 => 1,
                2..=4 => 2,
                5..=9 => 3,
                _ => 4,
            };
            let rows = count.div_ceil(cols).max(1);
            let gap = 12.0;
            let avail = ui.available_size();
            let tile_w = ((avail.x - gap * (cols as f32 - 1.0)) / cols as f32).max(220.0);
            let tile_h = ((avail.y - gap * (rows as f32 - 1.0)) / rows as f32)
                .clamp(190.0, (tile_w * 0.68).max(220.0));

            egui::ScrollArea::vertical().show(ui, |ui| {
                for row in 0..rows {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for col in 0..cols {
                            let idx = row * cols + col;
                            if idx >= count {
                                break;
                            }
                            let session = &mut sessions[idx];
                            session.poll_platform_hooks();
                            session.poll_recorder();
                            session.sync_gpu_texture(&ctx);

                            let (state, fb_w, fb_h, rtt_ms, fps, mic_on) = {
                                let st = session.shared.lock().unwrap_or_else(|e| e.into_inner());
                                (
                                    st.state.clone(),
                                    st.width,
                                    st.height,
                                    st.telemetry.average_rtt_ms,
                                    st.telemetry.fps,
                                    session.profile.local_resources.audio_recording,
                                )
                            };
                            let recording_secs = session.recording_elapsed_secs();
                            let title = if mask_addresses {
                                format!("Protected Session {}", idx + 1)
                            } else {
                                session.title.clone()
                            };

                            let dot_col = match state {
                                SessionState::Connected => Color32::from_rgb(60, 205, 115),
                                SessionState::Connecting
                                | SessionState::Authenticating
                                | SessionState::Reconnecting { .. } => {
                                    Color32::from_rgb(235, 180, 55)
                                }
                                SessionState::Disconnected(_) | SessionState::Failed(_) => {
                                    Color32::from_rgb(225, 80, 80)
                                }
                            };

                            Frame::new()
                                .fill(Color32::from_rgb(22, 26, 34))
                                .stroke(Stroke::new(1.0, Color32::from_rgb(56, 66, 84)))
                                .corner_radius(7.0)
                                .inner_margin(Margin::same(6))
                                .show(ui, |ui| {
                                    ui.set_width(tile_w - 14.0);
                                    ui.set_height(tile_h - 14.0);

                                    // Tile top strip
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("●").color(dot_col).size(10.0));
                                        let label_max = (tile_w - 185.0).max(80.0);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(label_max, 18.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.set_max_width(label_max);
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&title)
                                                            .color(Color32::WHITE)
                                                            .strong()
                                                            .size(12.0),
                                                    )
                                                    .truncate(),
                                                );
                                            },
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                if ui
                                                    .small_button("×")
                                                    .on_hover_text("Disconnect")
                                                    .clicked()
                                                {
                                                    actions
                                                        .push(WallAction::CloseSession(session.id));
                                                }
                                                if matches!(
                                                    state,
                                                    SessionState::Disconnected(_)
                                                        | SessionState::Failed(_)
                                                ) && ui
                                                    .small_button("↻")
                                                    .on_hover_text("Reconnect")
                                                    .clicked()
                                                {
                                                    actions.push(WallAction::ReconnectSession(
                                                        session.id,
                                                    ));
                                                }
                                                if let Some(secs) = recording_secs {
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "● {:02}:{:02}",
                                                            secs / 60,
                                                            secs % 60
                                                        ))
                                                        .color(Color32::from_rgb(245, 78, 78))
                                                        .strong()
                                                        .size(10.5),
                                                    );
                                                }
                                                if mic_on && state == SessionState::Connected {
                                                    ui.label(
                                                        RichText::new("MIC")
                                                            .color(Color32::from_rgb(90, 220, 145))
                                                            .monospace()
                                                            .size(9.5),
                                                    );
                                                }
                                                if state == SessionState::Connected {
                                                    let stat = match rtt_ms {
                                                        Some(ms) => format!("{ms}ms {fps:.0}fps"),
                                                        None => format!("{fps:.0}fps"),
                                                    };
                                                    ui.label(
                                                        RichText::new(stat)
                                                            .color(Color32::from_rgb(145, 165, 190))
                                                            .size(10.5),
                                                    );
                                                }
                                            },
                                        );
                                    });

                                    ui.add_space(4.0);

                                    // Live remote desktop preview canvas
                                    let preview_size = Vec2::new(
                                        (ui.available_width()).max(80.0),
                                        (ui.available_height()).max(80.0),
                                    );
                                    let (preview_rect, resp) =
                                        ui.allocate_exact_size(preview_size, Sense::click());
                                    let p = ui.painter();
                                    p.rect_filled(preview_rect, 4.0, Color32::from_rgb(10, 12, 16));

                                    if let Some(tex) = &session.texture {
                                        let fb_sz = Vec2::new(
                                            f32::from(fb_w.max(1)),
                                            f32::from(fb_h.max(1)),
                                        );
                                        let scale = (preview_rect.width() / fb_sz.x)
                                            .min(preview_rect.height() / fb_sz.y)
                                            .max(0.05);
                                        let img_rect = Rect::from_center_size(
                                            preview_rect.center(),
                                            fb_sz * scale,
                                        );
                                        p.image(
                                            tex.id(),
                                            img_rect,
                                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                                            Color32::WHITE,
                                        );
                                    } else {
                                        p.text(
                                            preview_rect.center(),
                                            egui::Align2::CENTER_CENTER,
                                            state.label(),
                                            egui::FontId::proportional(12.5),
                                            Color32::from_rgb(170, 185, 205),
                                        );
                                    }

                                    if resp.hovered() {
                                        p.rect_stroke(
                                            preview_rect,
                                            4.0,
                                            Stroke::new(2.0, Color32::from_rgb(64, 162, 255)),
                                            egui::StrokeKind::Inside,
                                        );
                                        ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                                    }
                                    if resp.clicked() {
                                        actions.push(WallAction::OpenSession(session.id));
                                    }
                                });
                        }
                    });
                    ui.add_space(gap);
                }
            });
        });

    actions
}
