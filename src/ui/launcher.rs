use egui::{Align, Color32, Frame, Layout, RichText, Stroke, Vec2};
use uuid::Uuid;

use crate::profile::{
    AudioPlaybackSetting, AudioQualitySetting, ColorDepth, ConnectionProfile, ConnectionSpeed,
    DriveRedirectMode, GatewayMode, KeyboardHookMode, ProfileStore, RESOLUTION_PRESETS,
    RemoteGuardSetting, SCALE_FACTORS, ScalingMode, ServerAuthLevel, SharedFolder,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptionsTab {
    #[default]
    General,
    Display,
    LocalResources,
    Experience,
    Advanced,
}

impl OptionsTab {
    pub const ALL: &'static [Self] = &[
        Self::General,
        Self::Display,
        Self::LocalResources,
        Self::Experience,
        Self::Advanced,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Display => "Display",
            Self::LocalResources => "Local Resources",
            Self::Experience => "Experience",
            Self::Advanced => "Advanced",
        }
    }
}

/// Actions emitted by the Launcher UI back to the top-level `RustopApp`.
pub enum LauncherAction {
    Connect,
    SaveProfile,
    NewProfile,
    SelectProfile(Uuid),
    ConnectProfile(Uuid),
    DuplicateProfile(Uuid),
    DeleteProfile(Uuid),
    ToggleFavorite(Uuid),
    ImportRdpFile,
    ExportRdpFile,
    TestPing,
    SendWol,
    ClearSavedPassword,
}

/// State owned by the classic `mstsc.exe`-inspired Launcher screen.
pub struct LauncherState {
    pub draft: ConnectionProfile,
    pub password_input: String,
    pub gateway_password_input: String,
    pub show_password: bool,
    pub password_loaded_from_keyring: bool,
    pub show_options: bool,
    pub active_tab: OptionsTab,
    pub search_query: String,
    pub ping_status: Option<(bool, String)>,
    pub status_banner: Option<(bool, String)>,
    pub show_more_resources: bool,
}

impl Default for LauncherState {
    fn default() -> Self {
        Self {
            draft: ConnectionProfile::default(),
            password_input: String::new(),
            gateway_password_input: String::new(),
            show_password: false,
            password_loaded_from_keyring: false,
            show_options: false,
            active_tab: OptionsTab::General,
            search_query: String::new(),
            ping_status: None,
            status_banner: None,
            show_more_resources: false,
        }
    }
}

impl LauncherState {
    pub fn show(&mut self, ui: &mut egui::Ui, store: &mut ProfileStore) -> Vec<LauncherAction> {
        let mut actions = Vec::new();

        // Left collapsible Saved Profiles panel
        if store.show_profiles_sidebar {
            egui::Panel::left("rustop_profiles_sidebar")
                .resizable(true)
                .default_size(245.0)
                .min_size(190.0)
                .max_size(360.0)
                .show(ui, |ui| {
                    self.render_profiles_sidebar(ui, store, &mut actions);
                });
        }

        // Main clean classic mstsc-style connection panel
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(10.0);
                // Center the classic card cleanly with breathing room
                let max_width = if self.show_options { 660.0 } else { 520.0 };
                let avail = ui.available_width();
                let side_margin = ((avail - max_width) * 0.5).max(12.0);
                ui.horizontal(|ui| {
                    ui.add_space(side_margin);
                    ui.vertical(|ui| {
                        ui.set_max_width(max_width.min(avail - 24.0));
                        self.render_main_card(ui, store, &mut actions);
                    });
                });
                ui.add_space(16.0);
            });
        });

        actions
    }

    fn render_profiles_sidebar(
        &mut self,
        ui: &mut egui::Ui,
        store: &ProfileStore,
        actions: &mut Vec<LauncherAction>,
    ) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Saved Profiles").strong().size(14.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .button("+ New")
                    .on_hover_text("Create a new connection profile")
                    .clicked()
                {
                    actions.push(LauncherAction::NewProfile);
                }
            });
        });

        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.search_query)
                .hint_text("Search profiles or hosts...")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(6.0);
        ui.separator();

        // Filter and sort: Favorites first, then alphabetical by display title
        let q = self.search_query.trim().to_ascii_lowercase();
        let mut sorted: Vec<&ConnectionProfile> = store
            .profiles
            .iter()
            .filter(|p| {
                if q.is_empty() {
                    return true;
                }
                p.name.to_ascii_lowercase().contains(&q)
                    || p.general.computer.to_ascii_lowercase().contains(&q)
                    || p.general.username.to_ascii_lowercase().contains(&q)
                    || p.group.to_ascii_lowercase().contains(&q)
            })
            .collect();
        sorted.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| {
                    a.group
                        .to_ascii_lowercase()
                        .cmp(&b.group.to_ascii_lowercase())
                })
                .then_with(|| {
                    a.display_title()
                        .to_ascii_lowercase()
                        .cmp(&b.display_title().to_ascii_lowercase())
                })
        });

        let footer_height = 40.0;
        let list_height = (ui.available_height() - footer_height).max(80.0);

        egui::ScrollArea::vertical()
            .max_height(list_height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if sorted.is_empty() {
                    ui.add_space(16.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(if store.profiles.is_empty() {
                                "No saved profiles yet.\nFill in a computer and click\n\"Save Profile\"."
                            } else {
                                "No matching profiles."
                            })
                            .weak()
                            .size(12.0),
                        );
                    });
                } else {
                    let mut current_group: Option<&str> = None;
                    for p in sorted {
                        let grp = if p.favorite {
                            "Favorites"
                        } else if p.group.trim().is_empty() {
                            "Default"
                        } else {
                            p.group.trim()
                        };
                        if current_group != Some(grp) {
                            current_group = Some(grp);
                            ui.add_space(4.0);
                            ui.label(RichText::new(grp).small().weak().strong());
                        }

                        let selected = p.id == self.draft.id;
                        let bg = if selected {
                            ui.visuals().selection.bg_fill.gamma_multiply(0.45)
                        } else {
                            Color32::TRANSPARENT
                        };
                        let stroke = if selected {
                            ui.visuals().selection.stroke
                        } else {
                            Stroke::NONE
                        };

                        let resp = Frame::new()
                            .fill(bg)
                            .stroke(stroke)
                            .corner_radius(6.0)
                            .inner_margin(egui::Margin::symmetric(8, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    let star = if p.favorite { "★" } else { "☆" };
                                    if ui
                                        .small_button(star)
                                        .on_hover_text("Toggle favorite")
                                        .clicked()
                                    {
                                        actions.push(LauncherAction::ToggleFavorite(p.id));
                                    }
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(p.display_title()).strong().size(13.0));
                                        let sub = if p.general.username.trim().is_empty() {
                                            p.general.display_address()
                                        } else {
                                            format!(
                                                "{}  •  {}",
                                                p.general.display_address(),
                                                p.general.username.trim()
                                            )
                                        };
                                        ui.label(RichText::new(sub).weak().size(11.0));
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui
                                            .small_button("▶")
                                            .on_hover_text("Connect now")
                                            .clicked()
                                        {
                                            actions.push(LauncherAction::ConnectProfile(p.id));
                                        }
                                    });
                                });
                            })
                            .response
                            .interact(egui::Sense::click());

                        if resp.clicked() {
                            actions.push(LauncherAction::SelectProfile(p.id));
                        }
                        if resp.double_clicked() {
                            actions.push(LauncherAction::ConnectProfile(p.id));
                        }
                        resp.context_menu(|ui| {
                            if ui.button("Connect").clicked() {
                                actions.push(LauncherAction::ConnectProfile(p.id));
                                ui.close();
                            }
                            if ui.button("Duplicate").clicked() {
                                actions.push(LauncherAction::DuplicateProfile(p.id));
                                ui.close();
                            }
                            if ui
                                .button(if p.favorite {
                                    "Remove Favorite"
                                } else {
                                    "Add to Favorites"
                                })
                                .clicked()
                            {
                                actions.push(LauncherAction::ToggleFavorite(p.id));
                                ui.close();
                            }
                            ui.separator();
                            if ui
                                .button(RichText::new("Delete").color(Color32::from_rgb(235, 95, 95)))
                                .clicked()
                            {
                                actions.push(LauncherAction::DeleteProfile(p.id));
                                ui.close();
                            }
                        });
                    }
                }
            });

        ui.separator();
        ui.horizontal(|ui| {
            if ui
                .button("Open .rdp")
                .on_hover_text("Import a Windows .rdp file")
                .clicked()
            {
                actions.push(LauncherAction::ImportRdpFile);
            }
            if ui
                .button("Save .rdp")
                .on_hover_text("Export current settings to a standard .rdp file")
                .clicked()
            {
                actions.push(LauncherAction::ExportRdpFile);
            }
        });
    }

    fn render_main_card(
        &mut self,
        ui: &mut egui::Ui,
        store: &mut ProfileStore,
        actions: &mut Vec<LauncherAction>,
    ) {
        let dark = ui.visuals().dark_mode;
        let card_bg = if dark {
            Color32::from_rgb(30, 33, 40)
        } else {
            Color32::from_rgb(248, 250, 253)
        };
        let border_col = if dark {
            Color32::from_rgb(56, 62, 74)
        } else {
            Color32::from_rgb(210, 218, 230)
        };
        let accent = Color32::from_rgb(36, 120, 224);

        Frame::new()
            .fill(card_bg)
            .stroke(Stroke::new(1.0, border_col))
            .corner_radius(10.0)
            .inner_margin(egui::Margin::same(18))
            .show(ui, |ui| {
                // Classic mstsc-inspired crisp header banner
                ui.horizontal(|ui| {
                    // Accent desktop icon badge
                    Frame::new()
                        .fill(accent)
                        .corner_radius(7.0)
                        .inner_margin(egui::Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("RDP")
                                    .color(Color32::WHITE)
                                    .strong()
                                    .size(13.0),
                            );
                        });
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Rustop").strong().size(20.0));
                        ui.label(
                            RichText::new("Remote Desktop Connection  •  Fast Pure-Rust Client")
                                .weak()
                                .size(12.0),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let sidebar_label = if store.show_profiles_sidebar {
                            "◀ Profiles"
                        } else {
                            "▶ Profiles"
                        };
                        if ui
                            .button(sidebar_label)
                            .on_hover_text("Show or hide saved profiles list")
                            .clicked()
                        {
                            store.show_profiles_sidebar = !store.show_profiles_sidebar;
                            let _ = store.save_default();
                        }
                    });
                });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(10.0);

                // Status notice banner (if any)
                if let Some((ok, msg)) = &self.status_banner {
                    let banner_col = if *ok {
                        Color32::from_rgb(46, 160, 95)
                    } else {
                        Color32::from_rgb(220, 80, 80)
                    };
                    Frame::new()
                        .fill(banner_col.gamma_multiply(0.16))
                        .stroke(Stroke::new(1.0, banner_col.gamma_multiply(0.6)))
                        .corner_radius(6.0)
                        .inner_margin(egui::Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.label(RichText::new(msg).color(banner_col).size(12.0));
                        });
                    ui.add_space(8.0);
                }

                // Core simple mstsc.exe fields (always visible, dead simple)
                let mut enter_pressed = false;
                egui::Grid::new("rustop_quick_connect_grid")
                    .num_columns(2)
                    .spacing([12.0, 10.0])
                    .min_col_width(95.0)
                    .show(ui, |ui| {
                        // Computer row
                        ui.label(RichText::new("Computer:").strong());
                        ui.horizontal(|ui| {
                            let host_edit = ui.add(
                                egui::TextEdit::singleline(&mut self.draft.general.computer)
                                    .hint_text("hostname or IP[:port]  (e.g. 192.168.1.50)")
                                    .desired_width((ui.available_width() - 96.0).max(160.0)),
                            );
                            if host_edit.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                enter_pressed = true;
                            }

                            // Recent computers quick dropdown
                            if !store.recent_computers.is_empty() {
                                ui.menu_button("▾", |ui| {
                                    ui.label(RichText::new("Recent computers").small().weak());
                                    ui.separator();
                                    for recent in &store.recent_computers {
                                        if ui.button(recent).clicked() {
                                            self.draft.general.computer = recent.clone();
                                            ui.close();
                                        }
                                    }
                                });
                            }

                            if ui
                                .button("Ping")
                                .on_hover_text("Test TCP reachability & latency to port 3389")
                                .clicked()
                            {
                                actions.push(LauncherAction::TestPing);
                            }
                        });
                        ui.end_row();

                        // Optional ping result feedback
                        if let Some((ok, text)) = &self.ping_status {
                            ui.label("");
                            let col = if *ok {
                                Color32::from_rgb(56, 180, 105)
                            } else {
                                Color32::from_rgb(230, 95, 95)
                            };
                            ui.label(RichText::new(text).color(col).size(11.5));
                            ui.end_row();
                        }

                        // Username row
                        ui.label(RichText::new("User name:").strong());
                        let user_edit = ui.add(
                            egui::TextEdit::singleline(&mut self.draft.general.username)
                                .hint_text("Administrator  or  DOMAIN\\user  or  user@domain")
                                .desired_width(f32::INFINITY),
                        );
                        if user_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            enter_pressed = true;
                        }
                        ui.end_row();

                        // Password row
                        ui.label(RichText::new("Password:").strong());
                        ui.horizontal(|ui| {
                            let pw_edit = ui.add(
                                egui::TextEdit::singleline(&mut self.password_input)
                                    .password(!self.show_password)
                                    .hint_text(if self.password_loaded_from_keyring {
                                        "Loaded from OS Keyring"
                                    } else {
                                        "Optional — prompts before connect if left blank"
                                    })
                                    .desired_width((ui.available_width() - 56.0).max(140.0)),
                            );
                            if pw_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                enter_pressed = true;
                            }
                            let toggle = if self.show_password { "Hide" } else { "Show" };
                            if ui.button(toggle).clicked() {
                                self.show_password = !self.show_password;
                            }
                        });
                        ui.end_row();

                        // Save credentials checkbox
                        ui.label("");
                        ui.horizontal(|ui| {
                            ui.checkbox(
                                &mut self.draft.general.save_credentials,
                                "Allow me to save credentials (OS Keyring)",
                            );
                            if self.password_loaded_from_keyring {
                                ui.label(
                                    RichText::new("🔒 Keyring")
                                        .small()
                                        .color(Color32::from_rgb(65, 175, 115)),
                                );
                            }
                        });
                        ui.end_row();
                    });

                ui.add_space(12.0);

                // Classic mstsc.exe action bar: Show Options | Save Profile   ...   Connect
                ui.horizontal(|ui| {
                    let opt_label = if self.show_options {
                        "▴ Hide Options"
                    } else {
                        "▾ Show Options"
                    };
                    if ui.button(opt_label).clicked() {
                        self.show_options = !self.show_options;
                    }

                    if ui
                        .button("Save Profile")
                        .on_hover_text("Save this connection to your Rustop profiles")
                        .clicked()
                    {
                        actions.push(LauncherAction::SaveProfile);
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can_connect = !self.draft.general.computer.trim().is_empty();
                        let connect_btn = egui::Button::new(
                            RichText::new("  Connect  ")
                                .color(Color32::WHITE)
                                .strong()
                                .size(14.0),
                        )
                        .fill(if can_connect {
                            accent
                        } else {
                            Color32::from_gray(95)
                        })
                        .min_size(Vec2::new(112.0, 32.0));

                        if ui.add_enabled(can_connect, connect_btn).clicked()
                            || (enter_pressed && can_connect)
                        {
                            actions.push(LauncherAction::Connect);
                        }
                    });
                });

                // Expandable 5 classic mstsc.exe tabs
                if self.show_options {
                    ui.add_space(14.0);
                    ui.separator();
                    ui.add_space(8.0);

                    ui.horizontal_wrapped(|ui| {
                        for &tab in OptionsTab::ALL {
                            ui.selectable_value(&mut self.active_tab, tab, tab.label());
                        }
                    });
                    ui.separator();
                    ui.add_space(8.0);

                    match self.active_tab {
                        OptionsTab::General => self.render_tab_general(ui, actions),
                        OptionsTab::Display => self.render_tab_display(ui),
                        OptionsTab::LocalResources => self.render_tab_local_resources(ui),
                        OptionsTab::Experience => self.render_tab_experience(ui),
                        OptionsTab::Advanced => self.render_tab_advanced(ui),
                    }
                }
            });
    }

    fn render_tab_general(&mut self, ui: &mut egui::Ui, actions: &mut Vec<LauncherAction>) {
        ui.label(RichText::new("Profile & Logon Settings").strong());
        ui.add_space(6.0);

        egui::Grid::new("tab_general_grid")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .min_col_width(130.0)
            .show(ui, |ui| {
                ui.label("Profile name:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft.name)
                        .hint_text("e.g. Work Desktop, Home Server")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Group / Folder:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft.group)
                        .hint_text("Default")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Domain (optional):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft.general.domain)
                        .hint_text("CORP")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Default port:");
                ui.add(egui::DragValue::new(&mut self.draft.general.port).range(1..=65535));
                ui.end_row();

                ui.label("Credentials:");
                ui.horizontal(|ui| {
                    ui.checkbox(
                        &mut self.draft.general.always_prompt_credentials,
                        "Always ask for credentials",
                    );
                    if self.password_loaded_from_keyring
                        && ui.button("Forget Saved Password").clicked()
                    {
                        actions.push(LauncherAction::ClearSavedPassword);
                    }
                });
                ui.end_row();

                ui.label("Wake-on-LAN MAC:");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.draft.mac_address)
                            .hint_text("AA:BB:CC:DD:EE:FF (optional)")
                            .desired_width(210.0),
                    );
                    let has_mac = !self.draft.mac_address.trim().is_empty();
                    if ui
                        .add_enabled(has_mac, egui::Button::new("Wake PC"))
                        .on_hover_text("Send Wake-on-LAN magic packet")
                        .clicked()
                    {
                        actions.push(LauncherAction::SendWol);
                    }
                });
                ui.end_row();

                ui.label("Notes:");
                ui.add(
                    egui::TextEdit::multiline(&mut self.draft.notes)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
            });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);
        ui.label(RichText::new("Connection Settings (.rdp Files)").strong());
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("Save Profile").clicked() {
                actions.push(LauncherAction::SaveProfile);
            }
            if ui.button("Save As (.rdp)...").clicked() {
                actions.push(LauncherAction::ExportRdpFile);
            }
            if ui.button("Open (.rdp)...").clicked() {
                actions.push(LauncherAction::ImportRdpFile);
            }
        });
    }

    fn render_tab_display(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Display Configuration").strong());
        ui.add_space(6.0);

        let mut slider_idx = self.draft.display.slider_index();
        let max_idx = RESOLUTION_PRESETS.len();
        let label_text = if self.draft.display.fullscreen {
            "Full Screen".to_owned()
        } else {
            format!(
                "{} x {} pixels",
                self.draft.display.width, self.draft.display.height
            )
        };

        ui.horizontal(|ui| {
            ui.label("Small");
            let changed = ui
                .add(
                    egui::Slider::new(&mut slider_idx, 0..=max_idx)
                        .show_value(false)
                        .trailing_fill(true),
                )
                .changed();
            ui.label("Large (Full Screen)");
            if changed {
                self.draft.display.apply_slider_index(slider_idx);
            }
        });
        ui.label(RichText::new(label_text).strong().size(12.5));
        ui.add_space(6.0);

        egui::Grid::new("tab_display_grid")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .min_col_width(140.0)
            .show(ui, |ui| {
                ui.label("Custom resolution:");
                ui.horizontal(|ui| {
                    ui.add_enabled(
                        !self.draft.display.fullscreen,
                        egui::DragValue::new(&mut self.draft.display.width)
                            .range(640..=8192)
                            .prefix("W: "),
                    );
                    ui.label("×");
                    ui.add_enabled(
                        !self.draft.display.fullscreen,
                        egui::DragValue::new(&mut self.draft.display.height)
                            .range(480..=8192)
                            .prefix("H: "),
                    );
                    ui.checkbox(&mut self.draft.display.fullscreen, "Full screen");
                });
                ui.end_row();

                ui.label("Window resize behavior:");
                egui::ComboBox::from_id_salt("scaling_mode_combo")
                    .selected_text(self.draft.display.scaling_mode.label())
                    .show_ui(ui, |ui| {
                        for mode in [
                            ScalingMode::DynamicResize,
                            ScalingMode::FitToWindow,
                            ScalingMode::NativeOneToOne,
                        ] {
                            ui.selectable_value(
                                &mut self.draft.display.scaling_mode,
                                mode,
                                mode.label(),
                            );
                        }
                    });
                ui.end_row();

                ui.label("Display scaling (HiDPI):");
                egui::ComboBox::from_id_salt("scale_factor_combo")
                    .selected_text(format!("{}%", self.draft.display.scale_factor))
                    .show_ui(ui, |ui| {
                        for &sf in SCALE_FACTORS {
                            ui.selectable_value(
                                &mut self.draft.display.scale_factor,
                                sf,
                                format!("{sf}%"),
                            );
                        }
                    });
                ui.end_row();

                ui.label("Colors:");
                egui::ComboBox::from_id_salt("color_depth_combo")
                    .selected_text(self.draft.display.color_depth.label())
                    .show_ui(ui, |ui| {
                        for &depth in ColorDepth::ALL {
                            ui.selectable_value(
                                &mut self.draft.display.color_depth,
                                depth,
                                depth.label(),
                            );
                        }
                    });
                ui.end_row();
            });

        ui.add_space(6.0);
        ui.checkbox(
            &mut self.draft.display.use_all_monitors,
            "Use all my monitors for the remote session",
        );
        ui.checkbox(
            &mut self.draft.display.display_connection_bar,
            "Display the connection bar when I use the full screen",
        );
        ui.add_enabled(
            self.draft.display.display_connection_bar,
            egui::Checkbox::new(
                &mut self.draft.display.pin_connection_bar,
                "Pin the connection bar by default",
            ),
        );
    }

    fn render_tab_local_resources(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Remote Audio").strong());
        ui.add_space(4.0);
        egui::Grid::new("tab_resources_audio")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .min_col_width(150.0)
            .show(ui, |ui| {
                ui.label("Remote audio playback:");
                egui::ComboBox::from_id_salt("audio_playback_combo")
                    .selected_text(self.draft.local_resources.audio_playback.label())
                    .show_ui(ui, |ui| {
                        for &opt in AudioPlaybackSetting::ALL {
                            ui.selectable_value(
                                &mut self.draft.local_resources.audio_playback,
                                opt,
                                opt.label(),
                            );
                        }
                    });
                ui.end_row();

                ui.label("Audio quality:");
                egui::ComboBox::from_id_salt("audio_quality_combo")
                    .selected_text(self.draft.local_resources.audio_quality.label())
                    .show_ui(ui, |ui| {
                        for &opt in AudioQualitySetting::ALL {
                            ui.selectable_value(
                                &mut self.draft.local_resources.audio_quality,
                                opt,
                                opt.label(),
                            );
                        }
                    });
                ui.end_row();

                ui.label("Remote audio recording:");
                ui.checkbox(
                    &mut self.draft.local_resources.audio_recording,
                    "Record from this computer (Microphone)",
                );
                ui.end_row();
            });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        ui.label(RichText::new("Keyboard").strong());
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("Apply Windows key combinations:");
            egui::ComboBox::from_id_salt("keyboard_hook_combo")
                .selected_text(self.draft.local_resources.keyboard_hook.label())
                .show_ui(ui, |ui| {
                    for &opt in KeyboardHookMode::ALL {
                        ui.selectable_value(
                            &mut self.draft.local_resources.keyboard_hook,
                            opt,
                            opt.label(),
                        );
                    }
                });
        });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        ui.label(RichText::new("Local Devices and Resources").strong());
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.draft.local_resources.redirect_clipboard,
                "Clipboard",
            );
            ui.checkbox(
                &mut self.draft.local_resources.redirect_printers,
                "Printers",
            );
            if cfg!(windows) {
                ui.add_enabled(
                    self.draft.local_resources.redirect_printers,
                    egui::Checkbox::new(&mut self.draft.local_resources.easy_print, "Easy Print"),
                );
            }
        });

        ui.add_space(4.0);
        let more_label = if self.show_more_resources {
            "▴ Hide More Devices"
        } else {
            "▾ More... (Drives, Smart Cards, Ports, PnP)"
        };
        if ui.button(more_label).clicked() {
            self.show_more_resources = !self.show_more_resources;
        }

        if self.show_more_resources {
            ui.add_space(6.0);
            ui.indent("more_resources_indent", |ui| {
                ui.checkbox(
                    &mut self.draft.local_resources.redirect_smartcards,
                    "Smart cards or Windows Hello for Business",
                );
                ui.checkbox(
                    &mut self.draft.local_resources.redirect_ports,
                    "Serial / Parallel Ports (COM / LPT)",
                );
                ui.checkbox(
                    &mut self.draft.local_resources.redirect_pnp_devices,
                    "Supported Plug and Play (PnP) devices",
                );

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Drives:");
                    egui::ComboBox::from_id_salt("drives_mode_combo")
                        .selected_text(self.draft.local_resources.redirect_drives_mode.label())
                        .show_ui(ui, |ui| {
                            for &mode in DriveRedirectMode::ALL {
                                ui.selectable_value(
                                    &mut self.draft.local_resources.redirect_drives_mode,
                                    mode,
                                    mode.label(),
                                );
                            }
                        });
                });

                if self.draft.local_resources.redirect_drives_mode
                    == DriveRedirectMode::CustomFolders
                {
                    ui.add_space(4.0);
                    let mut remove_idx = None;
                    for (idx, folder) in self
                        .draft
                        .local_resources
                        .shared_folders
                        .iter_mut()
                        .enumerate()
                    {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut folder.name)
                                    .desired_width(110.0)
                                    .hint_text("Share name"),
                            );
                            ui.label(folder.path.to_string_lossy().as_ref());
                            if ui.small_button("×").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                    }
                    if let Some(i) = remove_idx {
                        self.draft.local_resources.shared_folders.remove(i);
                    }
                    if ui.button("+ Add Local Folder...").clicked()
                        && let Some(dir) = rfd::FileDialog::new().pick_folder()
                    {
                        let name = dir
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("Shared")
                            .to_owned();
                        self.draft
                            .local_resources
                            .shared_folders
                            .push(SharedFolder { name, path: dir });
                    }
                }
            });
        }
    }

    fn render_tab_experience(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Performance").strong());
        ui.add_space(4.0);
        ui.label(
            RichText::new("Choose your connection speed to optimize performance:")
                .weak()
                .size(12.0),
        );
        ui.add_space(4.0);

        let prev_speed = self.draft.experience.connection_speed;
        let mut selected_speed = prev_speed;
        egui::ComboBox::from_id_salt("connection_speed_combo")
            .width(360.0)
            .selected_text(selected_speed.label())
            .show_ui(ui, |ui| {
                for &speed in ConnectionSpeed::ALL {
                    ui.selectable_value(&mut selected_speed, speed, speed.label());
                }
            });
        if selected_speed != prev_speed {
            self.draft.experience.apply_speed_preset(selected_speed);
        }

        ui.add_space(8.0);
        ui.label(RichText::new("Allow the following:").weak().size(12.0));
        ui.columns(2, |cols| {
            cols[0].checkbox(
                &mut self.draft.experience.desktop_background,
                "Desktop background",
            );
            cols[0].checkbox(&mut self.draft.experience.font_smoothing, "Font smoothing");
            cols[0].checkbox(
                &mut self.draft.experience.desktop_composition,
                "Desktop composition",
            );

            cols[1].checkbox(
                &mut self.draft.experience.show_window_drag,
                "Show window contents while dragging",
            );
            cols[1].checkbox(
                &mut self.draft.experience.menu_window_animation,
                "Menu and window animation",
            );
            cols[1].checkbox(&mut self.draft.experience.visual_styles, "Visual styles");
        });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        ui.label(RichText::new("Caching, Codecs & Reliability").strong());
        ui.add_space(4.0);

        ui.checkbox(
            &mut self.draft.experience.persistent_bitmap_caching,
            "Persistent bitmap caching (faster reconnects)",
        );
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.draft.experience.auto_reconnect,
                "Reconnect if the connection is dropped",
            );
            if self.draft.experience.auto_reconnect {
                ui.label("Max attempts:");
                ui.add(
                    egui::DragValue::new(&mut self.draft.experience.auto_reconnect_max_attempts)
                        .range(1..=20),
                );
            }
        });
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.draft.experience.enable_gfx,
                "Graphics Pipeline (EGFX / H.264 / RemoteFX)",
            );
            ui.checkbox(
                &mut self.draft.experience.enable_compression,
                "Bulk compression",
            );
        });
    }

    fn render_tab_advanced(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Server Authentication").strong());
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("If server authentication fails:");
            egui::ComboBox::from_id_salt("server_auth_combo")
                .width(260.0)
                .selected_text(self.draft.advanced.server_auth_level.label())
                .show_ui(ui, |ui| {
                    for &lvl in ServerAuthLevel::ALL {
                        ui.selectable_value(
                            &mut self.draft.advanced.server_auth_level,
                            lvl,
                            lvl.label(),
                        );
                    }
                });
        });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        ui.label(RichText::new("Connect From Anywhere (RD Gateway)").strong());
        ui.add_space(4.0);

        egui::ComboBox::from_id_salt("gateway_mode_combo")
            .width(340.0)
            .selected_text(self.draft.advanced.gateway.mode.label())
            .show_ui(ui, |ui| {
                for &mode in GatewayMode::ALL {
                    ui.selectable_value(&mut self.draft.advanced.gateway.mode, mode, mode.label());
                }
            });

        if self.draft.advanced.gateway.mode != GatewayMode::DoNotUse {
            ui.add_space(6.0);
            ui.indent("gw_settings_indent", |ui| {
                egui::Grid::new("gw_settings_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .min_col_width(130.0)
                    .show(ui, |ui| {
                        ui.label("Gateway server:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.draft.advanced.gateway.hostname)
                                .hint_text("rdg.company.com[:443]")
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();

                        ui.label("");
                        ui.horizontal(|ui| {
                            ui.checkbox(
                                &mut self.draft.advanced.gateway.bypass_local,
                                "Bypass RD Gateway for local addresses",
                            );
                            ui.checkbox(
                                &mut self.draft.advanced.gateway.use_rpch,
                                "Use RPC over HTTP",
                            );
                        });
                        ui.end_row();

                        ui.label("");
                        ui.checkbox(
                            &mut self.draft.advanced.gateway.use_same_credentials,
                            "Use my RD Gateway credentials for the remote computer",
                        );
                        ui.end_row();

                        if !self.draft.advanced.gateway.use_same_credentials {
                            ui.label("Gateway username:");
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut self.draft.advanced.gateway.username,
                                )
                                .desired_width(f32::INFINITY),
                            );
                            ui.end_row();

                            ui.label("Gateway domain:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.draft.advanced.gateway.domain)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();

                            ui.label("Gateway password:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.gateway_password_input)
                                    .password(true)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();
                        }
                    });
            });
        }

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        ui.label(RichText::new("Security, Programs & Enterprise Options").strong());
        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut self.draft.advanced.enable_nla,
                "Network Level Authentication (NLA / CredSSP)",
            );
            ui.checkbox(&mut self.draft.advanced.enable_tls, "TLS Encryption");
            ui.checkbox(
                &mut self.draft.advanced.admin_session,
                "Administrative session (/admin)",
            );
            ui.checkbox(
                &mut self.draft.advanced.restricted_admin,
                "Restricted Admin",
            );
        });

        ui.add_space(6.0);
        egui::Grid::new("tab_advanced_extra")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .min_col_width(140.0)
            .show(ui, |ui| {
                ui.label("Remote Credential Guard:");
                egui::ComboBox::from_id_salt("remote_guard_combo")
                    .selected_text(self.draft.advanced.remote_guard.label())
                    .show_ui(ui, |ui| {
                        for &mode in RemoteGuardSetting::ALL {
                            ui.selectable_value(
                                &mut self.draft.advanced.remote_guard,
                                mode,
                                mode.label(),
                            );
                        }
                    });
                ui.end_row();

                ui.label("Start program (optional):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft.advanced.alternate_shell)
                        .hint_text("e.g. C:\\Windows\\System32\\cmd.exe")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Start in folder:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft.advanced.shell_working_dir)
                        .hint_text("Working directory")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Load balance info:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft.advanced.load_balance_info)
                        .hint_text("tsv://MS Terminal Services Plugin.1.Collection")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Hyper-V VM ID:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft.advanced.vm_id)
                        .hint_text("Optional VM GUID for VMConnect")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Connection timeout (s):");
                ui.add(
                    egui::DragValue::new(&mut self.draft.advanced.connection_timeout_secs)
                        .range(5..=300),
                );
                ui.end_row();
            });
    }
}
