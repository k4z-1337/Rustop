use egui::{
    Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText, Stroke, Vec2,
};
use uuid::Uuid;

use crate::privacy::{mask_host, mask_username};
use crate::profile::{
    AudioPlaybackSetting, AudioQualitySetting, ColorDepth, ConnectionProfile, ConnectionSpeed,
    DriveRedirectMode, GatewayMode, KeyboardHookMode, ProfileStore, ProxyKind, RESOLUTION_PRESETS,
    RemoteGuardSetting, SCALE_FACTORS, ScalingMode, ServerAuthLevel, SharedFolder,
};
use crate::proxy::parse_proxy_uri;

pub const COMPACT_SIZE: [f32; 2] = [476.0, 266.0];
pub const EXPANDED_SIZE: [f32; 2] = [476.0, 575.0];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptionsTab {
    #[default]
    General,
    Display,
    LocalResources,
    Experience,
    Proxy,
    Advanced,
}

impl OptionsTab {
    pub const ALL: &'static [Self] = &[
        Self::General,
        Self::Display,
        Self::LocalResources,
        Self::Experience,
        Self::Proxy,
        Self::Advanced,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Display => "Display",
            Self::LocalResources => "Local Resources",
            Self::Experience => "Experience",
            Self::Proxy => "Proxy",
            Self::Advanced => "Advanced",
        }
    }
}

/// Actions emitted by the clean classic `mstsc.exe` Launcher UI back to `RustopApp`.
pub enum LauncherAction {
    Connect,
    ComputerChanged,
    SaveProfile,
    SaveProfileAs,
    NewProfile,
    SelectProfile(Uuid),
    DeleteProfile(Uuid),
    ToggleFavorite(Uuid),
    ImportRdpFile,
    ExportRdpFile,
    TestPing,
    TestProxy,
    SendWol,
    ClearSavedPassword,
    ClearSavedProxyPassword,
    OpenHelp,
    OpenTrustedCerts,
    ToggleOptions(bool),
    ToggleCaptureProtection,
    ToggleMaskAddresses,
    RequestClearAllData,
}

/// Clean, compact classic `mstsc.exe` launcher state.
pub struct LauncherState {
    pub draft: ConnectionProfile,
    pub password_input: String,
    pub gateway_password_input: String,
    pub proxy_password_input: String,
    pub proxy_show_password: bool,
    pub proxy_password_loaded_from_keyring: bool,
    pub proxy_uri_paste: String,
    pub proxy_test_status: Option<(bool, String)>,
    pub password_loaded_from_keyring: bool,
    pub show_options: bool,
    pub active_tab: OptionsTab,
    pub ping_status: Option<(bool, String)>,
    pub status_banner: Option<(bool, String)>,
    pub show_more_resources: bool,
    pub show_advanced_extra: bool,
    pub show_gateway_settings: bool,
    pub show_save_profile_prompt: bool,
    pub save_profile_name: String,
    icon_tex: Option<egui::TextureHandle>,
    banner_tex: Option<egui::TextureHandle>,
}

impl Default for LauncherState {
    fn default() -> Self {
        Self {
            draft: ConnectionProfile::default(),
            password_input: String::new(),
            gateway_password_input: String::new(),
            proxy_password_input: String::new(),
            proxy_show_password: false,
            proxy_password_loaded_from_keyring: false,
            proxy_uri_paste: String::new(),
            proxy_test_status: None,
            password_loaded_from_keyring: false,
            show_options: false,
            active_tab: OptionsTab::General,
            ping_status: None,
            status_banner: None,
            show_more_resources: false,
            show_advanced_extra: false,
            show_gateway_settings: false,
            show_save_profile_prompt: false,
            save_profile_name: String::new(),
            icon_tex: None,
            banner_tex: None,
        }
    }
}

impl LauncherState {
    pub fn show(&mut self, ui: &mut egui::Ui, store: &mut ProfileStore) -> Vec<LauncherAction> {
        let mut actions = Vec::new();
        let dark = ui.visuals().dark_mode;

        let panel_bg = if dark {
            Color32::from_rgb(28, 30, 36)
        } else {
            Color32::from_rgb(240, 240, 240)
        };

        egui::CentralPanel::default()
            .frame(Frame::new().fill(panel_bg).inner_margin(Margin::ZERO))
            .show(ui, |ui| {
                // 1. Crisp classic mstsc-style header banner (compact, modern)
                self.render_header_banner(ui, dark);

                // 2. Main body (either Compact 1:1 view or Expanded 5-tab view)
                let footer_h = 46.0;
                let body_h = (ui.available_height() - footer_h).max(110.0);

                let mut enter_pressed = false;
                Frame::new()
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.set_min_height(body_h - 20.0);
                        ui.set_max_height(body_h - 20.0);

                        if !self.show_options {
                            enter_pressed = self.render_compact_body(ui, store, &mut actions);
                        } else {
                            enter_pressed =
                                self.render_expanded_body(ui, store, &mut actions, dark);
                        }
                    });

                // 3. Classic bottom bar: [ (▾) Show Options ] [ Shield ]  ...  [ Connect ] [ Help ]
                self.render_footer_bar(ui, store, dark, enter_pressed, &mut actions);
            });

        // Optional Save Profile Name modal when clicking "Save Profile..."
        if self.show_save_profile_prompt {
            let mut close = false;
            let mut confirm = false;
            egui::Window::new("Save Profile")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ui.ctx(), |ui| {
                    ui.set_width(310.0);
                    ui.label("Profile name:");
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut self.save_profile_name)
                            .hint_text("e.g. Work PC, Home Server")
                            .desired_width(f32::INFINITY),
                    );
                    if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        confirm = true;
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("Group:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.draft.group)
                                .hint_text("Default")
                                .desired_width(f32::INFINITY),
                        );
                    });
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Save").clicked() {
                                confirm = true;
                            }
                        });
                    });
                });
            if confirm {
                self.draft.name = if self.save_profile_name.trim().is_empty() {
                    self.draft.display_title()
                } else {
                    self.save_profile_name.trim().to_owned()
                };
                self.show_save_profile_prompt = false;
                actions.push(LauncherAction::SaveProfileAs);
            } else if close {
                self.show_save_profile_prompt = false;
            }
        }

        actions
    }

    /// Draws the modern Windows 11 Fluent header banner using our generated artwork & monitor icon.
    pub(crate) fn render_header_banner(&mut self, ui: &mut egui::Ui, dark: bool) {
        if self.icon_tex.is_none() {
            self.icon_tex = crate::assets::load_icon_texture(ui.ctx());
        }
        if self.banner_tex.is_none() {
            self.banner_tex = crate::assets::load_banner_texture(ui.ctx());
        }

        let banner_h = 74.0;
        let (rect, _resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), banner_h),
            egui::Sense::hover(),
        );
        let p = ui.painter();
        let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));

        if let Some(banner) = &self.banner_tex {
            if dark {
                p.rect_filled(rect, 0.0, Color32::from_rgb(20, 30, 48));
                p.image(
                    banner.id(),
                    rect,
                    uv,
                    Color32::from_rgba_unmultiplied(110, 165, 255, 64),
                );
            } else {
                p.image(banner.id(), rect, uv, Color32::WHITE);
            }
        } else {
            let fill = if dark {
                Color32::from_rgb(24, 36, 56)
            } else {
                Color32::from_rgb(232, 241, 252)
            };
            p.rect_filled(rect, 0.0, fill);
        }

        // Bottom hairline divider
        let div_col = if dark {
            Color32::from_rgb(58, 66, 80)
        } else {
            Color32::from_rgb(206, 214, 224)
        };
        p.line_segment(
            [
                Pos2::new(rect.left(), rect.bottom()),
                Pos2::new(rect.right(), rect.bottom()),
            ],
            Stroke::new(1.0, div_col),
        );

        // Generated transparent Rustop monitor icon on the left
        let icon_rect = Rect::from_min_size(
            Pos2::new(rect.left() + 14.0, rect.top() + 8.0),
            Vec2::new(58.0, 58.0),
        );
        if let Some(icon) = &self.icon_tex {
            p.image(icon.id(), icon_rect, uv, Color32::WHITE);
        }

        // Two-line classic title: "Rustop" + bold "Remote Desktop"
        let text_x = rect.left() + 82.0;
        let top_col = if dark {
            Color32::from_rgb(138, 192, 255)
        } else {
            Color32::from_rgb(14, 72, 158)
        };
        let main_col = if dark {
            Color32::from_rgb(232, 242, 255)
        } else {
            Color32::from_rgb(8, 52, 132)
        };
        p.text(
            Pos2::new(text_x, rect.top() + 14.0),
            egui::Align2::LEFT_TOP,
            "Rustop",
            egui::FontId::proportional(17.5),
            top_col,
        );
        p.text(
            Pos2::new(text_x, rect.top() + 34.0),
            egui::Align2::LEFT_TOP,
            "Remote Desktop",
            egui::FontId::proportional(23.5),
            main_col,
        );
    }

    /// Exact 1:1 compact view matching screenshot #1: Computer dropdown, User name line, helper line.
    fn render_compact_body(
        &mut self,
        ui: &mut egui::Ui,
        store: &ProfileStore,
        actions: &mut Vec<LauncherAction>,
    ) -> bool {
        let mut enter_pressed = false;

        ui.add_space(6.0);
        let panel_w = ui.available_width().max(260.0);
        let val_col_w = (panel_w - 96.0).max(160.0);
        egui::Grid::new("rustop_compact_grid")
            .num_columns(2)
            .spacing([14.0, 12.0])
            .min_col_width(82.0)
            .max_col_width(val_col_w)
            .show(ui, |ui| {
                ui.label("Computer:");
                ui.allocate_ui_with_layout(
                    Vec2::new(val_col_w, 22.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.set_max_width(val_col_w);
                        enter_pressed = self.render_computer_combobox(ui, store, actions);
                    },
                );
                ui.end_row();

                ui.label("User name:");
                let user_display = if self.draft.general.username.trim().is_empty() {
                    "None specified".to_owned()
                } else if store.mask_addresses {
                    mask_username(&self.draft.general.username)
                } else if self.draft.general.domain.trim().is_empty() {
                    self.draft.general.username.trim().to_owned()
                } else {
                    format!(
                        "{}\\{}",
                        self.draft.general.domain.trim(),
                        self.draft.general.username.trim()
                    )
                };
                ui.allocate_ui_with_layout(
                    Vec2::new(val_col_w, 20.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.set_max_width(val_col_w);
                        let saved_badge_w = if self.password_loaded_from_keyring {
                            116.0
                        } else {
                            0.0
                        };
                        let max_user_w = (val_col_w - saved_badge_w).max(80.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(max_user_w, 20.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.set_max_width(max_user_w);
                                ui.add(egui::Label::new(&user_display).truncate())
                                    .on_hover_text(&user_display);
                            },
                        );
                        if self.password_loaded_from_keyring {
                            ui.label(
                                RichText::new("(credentials saved)")
                                    .small()
                                    .color(Color32::from_rgb(40, 135, 75)),
                            );
                        }
                    },
                );
                ui.end_row();

                if self.draft.advanced.proxy.is_enabled() {
                    ui.label("Proxy:");
                    let proxy_ep = if store.mask_addresses {
                        mask_host(&self.draft.advanced.proxy.display_endpoint())
                    } else {
                        self.draft.advanced.proxy.display_endpoint()
                    };
                    let proxy_text = format!(
                        "{}  •  {proxy_ep}",
                        self.draft.advanced.proxy.kind.short_label()
                    );
                    ui.allocate_ui_with_layout(
                        Vec2::new(val_col_w, 20.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.set_max_width(val_col_w);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&proxy_text)
                                        .color(Color32::from_rgb(90, 175, 250))
                                        .size(12.0),
                                )
                                .truncate(),
                            )
                            .on_hover_text(&proxy_text);
                        },
                    );
                    ui.end_row();
                }
            });

        ui.add_space(if self.draft.advanced.proxy.is_enabled() {
            6.0
        } else {
            12.0
        });
        ui.allocate_ui_with_layout(
            Vec2::new(panel_w, 0.0),
            Layout::top_down(Align::LEFT),
            |ui| {
                ui.set_max_width(panel_w);
                if let Some((ok, msg)) = &self.status_banner {
                    let col = if *ok {
                        Color32::from_rgb(30, 135, 70)
                    } else {
                        Color32::from_rgb(195, 45, 45)
                    };
                    ui.add(egui::Label::new(RichText::new(msg).color(col).size(12.0)).wrap());
                } else if self.draft.general.computer.trim().is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "The computer name field is blank. Enter a remote computer name or choose a saved profile.",
                            )
                            .size(12.0),
                        )
                        .wrap(),
                    );
                } else if self.password_loaded_from_keyring
                    && !self.draft.general.always_prompt_credentials
                {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Your saved credentials will be used to connect to this computer.",
                            )
                            .size(12.0),
                        )
                        .wrap(),
                    );
                } else {
                    ui.add(
                        egui::Label::new(
                            RichText::new("You will be asked for credentials when you connect.")
                                .size(12.0),
                        )
                        .wrap(),
                    );
                }
            },
        );

        enter_pressed
    }

    /// Expanded 1:1 classic 5-tab dialog matching screenshot #2.
    fn render_expanded_body(
        &mut self,
        ui: &mut egui::Ui,
        store: &ProfileStore,
        actions: &mut Vec<LauncherAction>,
        dark: bool,
    ) -> bool {
        let mut enter_pressed = false;

        // Classic attached tab strip
        ui.spacing_mut().item_spacing.x = 2.0;
        ui.horizontal(|ui| {
            for &tab in OptionsTab::ALL {
                let selected = self.active_tab == tab;
                let tab_bg = if selected {
                    if dark {
                        Color32::from_rgb(42, 46, 54)
                    } else {
                        Color32::WHITE
                    }
                } else if dark {
                    Color32::from_rgb(33, 36, 44)
                } else {
                    Color32::from_rgb(232, 232, 232)
                };
                let border = if dark {
                    Color32::from_rgb(72, 78, 92)
                } else {
                    Color32::from_rgb(196, 196, 196)
                };
                let btn = egui::Button::new(RichText::new(tab.label()).size(12.0))
                    .fill(tab_bg)
                    .stroke(Stroke::new(1.0, border))
                    .corner_radius(CornerRadius {
                        nw: 3,
                        ne: 3,
                        sw: 0,
                        se: 0,
                    });
                if ui.add(btn).clicked() {
                    self.active_tab = tab;
                }
            }
        });

        let tab_body_bg = if dark {
            Color32::from_rgb(38, 41, 48)
        } else {
            Color32::WHITE
        };
        let tab_border = if dark {
            Color32::from_rgb(72, 78, 92)
        } else {
            Color32::from_rgb(196, 196, 196)
        };

        Frame::new()
            .fill(tab_body_bg)
            .stroke(Stroke::new(1.0, tab_border))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_min_height(ui.available_height().max(260.0));
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if let Some((ok, msg)) = &self.status_banner {
                            let col = if *ok {
                                Color32::from_rgb(30, 145, 75)
                            } else {
                                Color32::from_rgb(205, 55, 55)
                            };
                            ui.label(RichText::new(msg).color(col).size(11.5));
                            ui.add_space(4.0);
                        }
                        match self.active_tab {
                            OptionsTab::General => {
                                enter_pressed = self.render_tab_general(ui, store, actions, dark);
                            }
                            OptionsTab::Display => self.render_tab_display(ui, dark),
                            OptionsTab::LocalResources => self.render_tab_local_resources(ui, dark),
                            OptionsTab::Experience => self.render_tab_experience(ui, dark),
                            OptionsTab::Proxy => self.render_tab_proxy(ui, store, actions, dark),
                            OptionsTab::Advanced => self.render_tab_advanced(ui, actions, dark),
                        }
                    });
            });

        enter_pressed
    }

    /// Classic `Computer:` input with integrated dropdown for Saved Profiles & Recent Hosts.
    fn render_computer_combobox(
        &mut self,
        ui: &mut egui::Ui,
        store: &ProfileStore,
        actions: &mut Vec<LauncherAction>,
    ) -> bool {
        let mut enter_pressed = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            let text_w = (ui.available_width() - 28.0).max(160.0);
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.draft.general.computer)
                    .password(store.mask_addresses)
                    .hint_text("Example: computer.fabrikam.com or 192.168.1.50")
                    .desired_width(text_w),
            );
            if resp.changed() {
                actions.push(LauncherAction::ComputerChanged);
            }
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                enter_pressed = true;
            }

            // Classic integrated combo dropdown arrow showing Saved Profiles + Recent Computers
            ui.menu_button("▾", |ui| {
                ui.set_min_width(250.0);
                if !store.profiles.is_empty() {
                    ui.label(RichText::new("Saved Profiles").small().strong().weak());
                    ui.separator();
                    let mut profiles: Vec<&ConnectionProfile> = store.profiles.iter().collect();
                    profiles.sort_by(|a, b| {
                        b.favorite.cmp(&a.favorite).then_with(|| {
                            a.display_title()
                                .to_ascii_lowercase()
                                .cmp(&b.display_title().to_ascii_lowercase())
                        })
                    });
                    for p in profiles {
                        let star = if p.favorite { "★ " } else { "" };
                        let label = if store.mask_addresses {
                            let masked = mask_host(&p.general.display_address());
                            if p.name.trim().is_empty()
                                || p.name.eq_ignore_ascii_case(&p.general.computer)
                            {
                                format!("{star}{masked}")
                            } else {
                                format!("{star}{}  ({masked})", p.name.trim())
                            }
                        } else if p.name.trim().is_empty()
                            || p.name.eq_ignore_ascii_case(&p.general.computer)
                        {
                            format!("{star}{}", p.general.display_address())
                        } else {
                            format!("{star}{}  ({})", p.name.trim(), p.general.display_address())
                        };
                        if ui.button(label).clicked() {
                            actions.push(LauncherAction::SelectProfile(p.id));
                            ui.close();
                        }
                    }
                }

                let extra_recents: Vec<&String> = store
                    .recent_computers
                    .iter()
                    .filter(|host| {
                        !store.profiles.iter().any(|p| {
                            p.general.computer.eq_ignore_ascii_case(host)
                                || p.general.display_address().eq_ignore_ascii_case(host)
                        })
                    })
                    .collect();

                if !extra_recents.is_empty() {
                    if !store.profiles.is_empty() {
                        ui.add_space(4.0);
                        ui.separator();
                    }
                    ui.label(RichText::new("Recent Computers").small().strong().weak());
                    ui.separator();
                    for host in extra_recents {
                        let display = if store.mask_addresses {
                            mask_host(host)
                        } else {
                            host.clone()
                        };
                        if ui.button(display).clicked() {
                            self.draft.general.computer = host.clone();
                            actions.push(LauncherAction::ComputerChanged);
                            ui.close();
                        }
                    }
                }

                if store.profiles.is_empty() && store.recent_computers.is_empty() {
                    ui.label(
                        RichText::new("No saved profiles or recent hosts yet.")
                            .weak()
                            .small(),
                    );
                }
            });
        });
        enter_pressed
    }

    fn render_footer_bar(
        &mut self,
        ui: &mut egui::Ui,
        store: &ProfileStore,
        dark: bool,
        enter_pressed: bool,
        actions: &mut Vec<LauncherAction>,
    ) {
        let sep_col = if dark {
            Color32::from_rgb(56, 60, 72)
        } else {
            Color32::from_rgb(218, 218, 218)
        };
        let p = ui.painter();
        let top_y = ui.cursor().top();
        p.line_segment(
            [
                Pos2::new(ui.max_rect().left(), top_y),
                Pos2::new(ui.max_rect().right(), top_y),
            ],
            Stroke::new(1.0, sep_col),
        );

        Frame::new()
            .inner_margin(Margin::symmetric(14, 9))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Left: classic "(▾) Show Options" / "(▴) Hide Options" + compact Privacy toggles
                    let opt_text = if self.show_options {
                        "▴  Hide Options"
                    } else {
                        "▾  Show Options"
                    };
                    if ui.add(egui::Button::new(opt_text).frame(false)).clicked() {
                        self.show_options = !self.show_options;
                        actions.push(LauncherAction::ToggleOptions(self.show_options));
                    }

                    ui.add_space(4.0);
                    let shield_on = store.protect_from_capture;
                    let shield_btn = egui::Button::new(
                        RichText::new(if shield_on { "Shield: ON" } else { "Shield" })
                            .size(11.5)
                            .color(if shield_on {
                                Color32::from_rgb(50, 210, 120)
                            } else {
                                ui.visuals().text_color()
                            }),
                    )
                    .stroke(if shield_on {
                        Stroke::new(1.2, Color32::from_rgb(45, 185, 105))
                    } else {
                        Stroke::new(1.0, ui.visuals().widgets.inactive.bg_stroke.color)
                    });
                    if ui
                        .add(shield_btn)
                        .on_hover_text(
                            "Screen Capture Protection (Ctrl+Alt+P): blacks out & hides Rustop from Discord, OBS, Zoom, Teams, and screenshots",
                        )
                        .clicked()
                    {
                        actions.push(LauncherAction::ToggleCaptureProtection);
                    }

                    let mask_on = store.mask_addresses;
                    let mask_btn = egui::Button::new(
                        RichText::new(if mask_on { "IP: Hidden" } else { "Hide IP" })
                            .size(11.5)
                            .color(if mask_on {
                                Color32::from_rgb(95, 175, 255)
                            } else {
                                ui.visuals().text_color()
                            }),
                    )
                    .stroke(if mask_on {
                        Stroke::new(1.2, Color32::from_rgb(70, 150, 240))
                    } else {
                        Stroke::new(1.0, ui.visuals().widgets.inactive.bg_stroke.color)
                    });
                    if ui
                        .add(mask_btn)
                        .on_hover_text(
                            "Mask IP addresses, hostnames, and usernames on screen (Streamer Mode)",
                        )
                        .clicked()
                    {
                        actions.push(LauncherAction::ToggleMaskAddresses);
                    }

                    // Right: [ Connect ] [ Help ]
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_sized([76.0, 26.0], egui::Button::new("Help"))
                            .clicked()
                        {
                            actions.push(LauncherAction::OpenHelp);
                        }

                        let can_connect = !self.draft.general.computer.trim().is_empty();
                        let accent_stroke = if can_connect {
                            Stroke::new(1.5, Color32::from_rgb(0, 120, 215))
                        } else {
                            Stroke::new(1.0, Color32::from_gray(160))
                        };
                        let connect_btn = egui::Button::new("Connect")
                            .stroke(accent_stroke)
                            .min_size(Vec2::new(82.0, 26.0));
                        if ui.add_enabled(can_connect, connect_btn).clicked()
                            || (enter_pressed && can_connect)
                        {
                            actions.push(LauncherAction::Connect);
                        }
                    });
                });
            });
    }

    // ── Classic Tab 1: General ───────────────────────────────────────────────

    fn render_tab_general(
        &mut self,
        ui: &mut egui::Ui,
        store: &ProfileStore,
        actions: &mut Vec<LauncherAction>,
        dark: bool,
    ) -> bool {
        let mut enter_pressed = false;

        group_box(ui, "Logon settings", dark, |ui| {
            ui.label("Enter the name of the remote computer.");
            ui.add_space(6.0);
            egui::Grid::new("gen_logon_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .min_col_width(82.0)
                .show(ui, |ui| {
                    ui.label("Computer:");
                    enter_pressed = self.render_computer_combobox(ui, store, actions);
                    ui.end_row();

                    ui.label("User name:");
                    let user_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.draft.general.username)
                            .password(store.mask_addresses)
                            .hint_text("user, DOMAIN\\user, or user@domain")
                            .desired_width(f32::INFINITY),
                    );
                    if user_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        enter_pressed = true;
                    }
                    ui.end_row();

                    ui.label("Password:");
                    let pw_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.password_input)
                            .password(true)
                            .hint_text(if self.password_loaded_from_keyring {
                                "Saved in OS Keyring"
                            } else {
                                "Leave blank to prompt when connecting"
                            })
                            .desired_width(f32::INFINITY),
                    );
                    if pw_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        enter_pressed = true;
                    }
                    ui.end_row();
                });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut self.draft.general.save_credentials,
                    "Allow me to save credentials",
                );
                if self.password_loaded_from_keyring && ui.small_button("Delete saved").clicked() {
                    actions.push(LauncherAction::ClearSavedPassword);
                }
            });
            ui.checkbox(
                &mut self.draft.general.always_prompt_credentials,
                "Always ask for credentials",
            );
        });

        ui.add_space(10.0);

        // Classic Connection settings + Saved Profiles in one super-clean box!
        group_box(ui, "Saved profiles & Connection settings", dark, |ui| {
            let is_saved = store.profiles.iter().any(|p| p.id == self.draft.id);

            // Compact Saved Profile picker row
            ui.horizontal(|ui| {
                ui.label("Profile:");
                let current_label = if is_saved {
                    self.draft.display_title()
                } else {
                    "(Unsaved connection)".to_owned()
                };
                egui::ComboBox::from_id_salt("gen_profile_picker")
                    .width(210.0)
                    .selected_text(current_label)
                    .show_ui(ui, |ui| {
                        if ui.button("+ New blank connection").clicked() {
                            actions.push(LauncherAction::NewProfile);
                        }
                        if !store.profiles.is_empty() {
                            ui.separator();
                            for p in &store.profiles {
                                let star = if p.favorite { "★ " } else { "" };
                                let label = format!("{star}{}", p.display_title());
                                if ui.selectable_label(p.id == self.draft.id, label).clicked() {
                                    actions.push(LauncherAction::SelectProfile(p.id));
                                }
                            }
                        }
                    });

                if is_saved {
                    let star = if self.draft.favorite { "★" } else { "☆" };
                    if ui
                        .small_button(star)
                        .on_hover_text("Pin to top of dropdown")
                        .clicked()
                    {
                        actions.push(LauncherAction::ToggleFavorite(self.draft.id));
                    }
                    if ui
                        .small_button("Delete")
                        .on_hover_text("Delete this saved profile")
                        .clicked()
                    {
                        actions.push(LauncherAction::DeleteProfile(self.draft.id));
                    }
                }
            });

            ui.add_space(8.0);
            ui.label(
                RichText::new("Save profiles inside Rustop or import/export standard .rdp files.")
                    .weak()
                    .size(11.5),
            );
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                if ui
                    .add_sized([74.0, 24.0], egui::Button::new("Save"))
                    .clicked()
                {
                    if is_saved || !self.draft.name.trim().is_empty() {
                        actions.push(LauncherAction::SaveProfile);
                    } else {
                        self.save_profile_name = self.draft.display_title();
                        self.show_save_profile_prompt = true;
                    }
                }
                if ui
                    .add_sized([92.0, 24.0], egui::Button::new("Save Profile..."))
                    .clicked()
                {
                    self.save_profile_name = self.draft.display_title();
                    self.show_save_profile_prompt = true;
                }
                if ui
                    .add_sized([86.0, 24.0], egui::Button::new("Save .rdp..."))
                    .clicked()
                {
                    actions.push(LauncherAction::ExportRdpFile);
                }
                if ui
                    .add_sized([82.0, 24.0], egui::Button::new("Open .rdp..."))
                    .clicked()
                {
                    actions.push(LauncherAction::ImportRdpFile);
                }
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Reset saved profiles, recent hosts & keyring passwords:")
                        .weak()
                        .size(11.5),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let clear_btn = egui::Button::new(
                        RichText::new("Clear All Data...")
                            .color(Color32::from_rgb(235, 95, 95))
                            .size(11.5),
                    )
                    .stroke(Stroke::new(1.0, Color32::from_rgb(185, 65, 65)));
                    if ui
                        .add(clear_btn)
                        .on_hover_text(
                            "Permanently delete all stored RDP profiles, recent hosts, saved passwords, and trusted certificates (asks for confirmation)",
                        )
                        .clicked()
                    {
                        actions.push(LauncherAction::RequestClearAllData);
                    }
                });
            });
        });

        enter_pressed
    }

    // ── Classic Tab 2: Display ───────────────────────────────────────────────

    fn render_tab_display(&mut self, ui: &mut egui::Ui, dark: bool) {
        group_box(ui, "Display configuration", dark, |ui| {
            ui.label("Choose the size of your remote desktop.");
            ui.add_space(6.0);

            let mut slider_idx = self.draft.display.slider_index();
            let max_idx = RESOLUTION_PRESETS.len();
            ui.horizontal(|ui| {
                ui.label("Small");
                let changed = ui
                    .add(
                        egui::Slider::new(&mut slider_idx, 0..=max_idx)
                            .show_value(false)
                            .trailing_fill(true),
                    )
                    .changed();
                ui.label("Large");
                if changed {
                    self.draft.display.apply_slider_index(slider_idx);
                }
            });

            let size_label = if self.draft.display.fullscreen {
                "Full Screen".to_owned()
            } else {
                format!(
                    "{} by {} pixels",
                    self.draft.display.width, self.draft.display.height
                )
            };
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(size_label).strong());
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Custom:");
                ui.add_enabled(
                    !self.draft.display.fullscreen,
                    egui::DragValue::new(&mut self.draft.display.width).range(640..=8192),
                );
                ui.label("×");
                ui.add_enabled(
                    !self.draft.display.fullscreen,
                    egui::DragValue::new(&mut self.draft.display.height).range(480..=8192),
                );
                ui.checkbox(&mut self.draft.display.fullscreen, "Full screen");
            });

            ui.add_space(4.0);
            ui.checkbox(
                &mut self.draft.display.use_all_monitors,
                "Use all my monitors for the remote session",
            );
        });

        ui.add_space(8.0);

        group_box(ui, "Colors", dark, |ui| {
            ui.label("Choose the color depth of the remote session:");
            ui.add_space(4.0);
            egui::ComboBox::from_id_salt("disp_color_depth")
                .width(240.0)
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
        });

        ui.add_space(8.0);

        group_box(ui, "Display & Scaling", dark, |ui| {
            egui::Grid::new("disp_scale_grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Window resize:");
                    egui::ComboBox::from_id_salt("disp_scaling_mode")
                        .width(180.0)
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

                    ui.label("HiDPI scaling:");
                    egui::ComboBox::from_id_salt("disp_hidpi")
                        .width(100.0)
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
                });

            ui.add_space(4.0);
            ui.checkbox(
                &mut self.draft.display.display_connection_bar,
                "Display the connection bar when I use the full screen",
            );
            ui.add_enabled(
                self.draft.display.display_connection_bar,
                egui::Checkbox::new(
                    &mut self.draft.display.pin_connection_bar,
                    "Pin the connection bar",
                ),
            );
        });
    }

    // ── Classic Tab 3: Local Resources ───────────────────────────────────────

    fn render_tab_local_resources(&mut self, ui: &mut egui::Ui, dark: bool) {
        group_box(ui, "Remote audio", dark, |ui| {
            egui::Grid::new("res_audio_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Playback:");
                    egui::ComboBox::from_id_salt("res_audio_play")
                        .width(210.0)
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

                    ui.label("Quality:");
                    egui::ComboBox::from_id_salt("res_audio_qual")
                        .width(210.0)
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
                });
            ui.checkbox(
                &mut self.draft.local_resources.audio_recording,
                "Record from this computer (Microphone)",
            );
        });

        ui.add_space(8.0);

        group_box(ui, "Keyboard", dark, |ui| {
            ui.label("Apply Windows key combinations:");
            ui.add_space(4.0);
            egui::ComboBox::from_id_salt("res_kbd_hook")
                .width(260.0)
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

        group_box(ui, "Local devices and resources", dark, |ui| {
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut self.draft.local_resources.redirect_printers,
                    "Printers",
                );
                ui.checkbox(
                    &mut self.draft.local_resources.redirect_clipboard,
                    "Clipboard",
                );
                if cfg!(windows) {
                    ui.add_enabled(
                        self.draft.local_resources.redirect_printers,
                        egui::Checkbox::new(
                            &mut self.draft.local_resources.easy_print,
                            "Easy Print",
                        ),
                    );
                }
            });

            ui.add_space(4.0);
            if ui
                .button(if self.show_more_resources {
                    "Hide More ▴"
                } else {
                    "More..."
                })
                .clicked()
            {
                self.show_more_resources = !self.show_more_resources;
            }

            if self.show_more_resources {
                ui.add_space(6.0);
                ui.checkbox(
                    &mut self.draft.local_resources.redirect_smartcards,
                    "Smart cards or Windows Hello for Business",
                );
                ui.checkbox(
                    &mut self.draft.local_resources.redirect_ports,
                    "Ports (Serial / Parallel)",
                );
                ui.checkbox(
                    &mut self.draft.local_resources.redirect_pnp_devices,
                    "Supported Plug and Play (PnP) devices",
                );
                ui.horizontal(|ui| {
                    ui.label("Drives:");
                    egui::ComboBox::from_id_salt("res_drives_mode")
                        .width(230.0)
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
                                egui::TextEdit::singleline(&mut folder.name).desired_width(90.0),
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
                    if ui.button("+ Add Folder...").clicked()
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
            }
        });
    }

    // ── Classic Tab 4: Experience ────────────────────────────────────────────

    fn render_tab_experience(&mut self, ui: &mut egui::Ui, dark: bool) {
        group_box(ui, "Performance", dark, |ui| {
            ui.label("Choose your connection speed to optimize performance:");
            ui.add_space(4.0);

            let prev = self.draft.experience.connection_speed;
            let mut sel = prev;
            egui::ComboBox::from_id_salt("exp_speed_combo")
                .width(340.0)
                .selected_text(sel.label())
                .show_ui(ui, |ui| {
                    for &speed in ConnectionSpeed::ALL {
                        ui.selectable_value(&mut sel, speed, speed.label());
                    }
                });
            if sel != prev {
                self.draft.experience.apply_speed_preset(sel);
            }

            ui.add_space(8.0);
            ui.label("Allow the following:");
            ui.checkbox(
                &mut self.draft.experience.desktop_background,
                "Desktop background",
            );
            ui.checkbox(&mut self.draft.experience.font_smoothing, "Font smoothing");
            ui.checkbox(
                &mut self.draft.experience.desktop_composition,
                "Desktop composition",
            );
            ui.checkbox(
                &mut self.draft.experience.show_window_drag,
                "Show window contents while dragging",
            );
            ui.checkbox(
                &mut self.draft.experience.menu_window_animation,
                "Menu and window animation",
            );
            ui.checkbox(&mut self.draft.experience.visual_styles, "Visual styles");

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            ui.checkbox(
                &mut self.draft.experience.persistent_bitmap_caching,
                "Persistent bitmap caching",
            );
            ui.checkbox(
                &mut self.draft.experience.auto_reconnect,
                "Reconnect if the connection is dropped",
            );
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut self.draft.experience.enable_gfx,
                    "Graphics pipeline (EGFX / H.264)",
                );
                ui.checkbox(&mut self.draft.experience.enable_compression, "Compression");
            });
        });
    }

    // ── Classic Tab 5: Advanced ──────────────────────────────────────────────

    fn render_tab_advanced(
        &mut self,
        ui: &mut egui::Ui,
        actions: &mut Vec<LauncherAction>,
        dark: bool,
    ) {
        group_box(ui, "Server authentication", dark, |ui| {
            ui.label("If server authentication fails:");
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("adv_auth_lvl")
                    .width(245.0)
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
                if ui.button("Certs...").clicked() {
                    actions.push(LauncherAction::OpenTrustedCerts);
                }
            });
        });

        ui.add_space(8.0);

        group_box(ui, "Connect from anywhere (RD Gateway)", dark, |ui| {
            ui.horizontal(|ui| {
                let summary = match self.draft.advanced.gateway.mode {
                    GatewayMode::DoNotUse => "Do not use an RD Gateway server".to_owned(),
                    GatewayMode::AutoDetect => {
                        "Automatically detect RD Gateway settings".to_owned()
                    }
                    GatewayMode::UseTheseSettings => {
                        if self.draft.advanced.gateway.hostname.trim().is_empty() {
                            "Use RD Gateway (not configured)".to_owned()
                        } else {
                            format!("Gateway: {}", self.draft.advanced.gateway.hostname.trim())
                        }
                    }
                };
                ui.label(summary);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button(if self.show_gateway_settings {
                            "Hide"
                        } else {
                            "Settings..."
                        })
                        .clicked()
                    {
                        self.show_gateway_settings = !self.show_gateway_settings;
                    }
                });
            });

            if self.show_gateway_settings {
                ui.add_space(6.0);
                egui::ComboBox::from_id_salt("adv_gw_mode")
                    .width(300.0)
                    .selected_text(self.draft.advanced.gateway.mode.label())
                    .show_ui(ui, |ui| {
                        for &mode in GatewayMode::ALL {
                            ui.selectable_value(
                                &mut self.draft.advanced.gateway.mode,
                                mode,
                                mode.label(),
                            );
                        }
                    });

                if self.draft.advanced.gateway.mode != GatewayMode::DoNotUse {
                    ui.add_space(4.0);
                    egui::Grid::new("adv_gw_grid")
                        .num_columns(2)
                        .spacing([8.0, 5.0])
                        .show(ui, |ui| {
                            ui.label("Server name:");
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut self.draft.advanced.gateway.hostname,
                                )
                                .hint_text("rdg.company.com")
                                .desired_width(f32::INFINITY),
                            );
                            ui.end_row();
                        });
                    ui.checkbox(
                        &mut self.draft.advanced.gateway.bypass_local,
                        "Bypass RD Gateway server for local addresses",
                    );
                    ui.checkbox(
                        &mut self.draft.advanced.gateway.use_same_credentials,
                        "Use my RD Gateway credentials for the remote computer",
                    );
                    if !self.draft.advanced.gateway.use_same_credentials {
                        egui::Grid::new("adv_gw_creds")
                            .num_columns(2)
                            .spacing([8.0, 5.0])
                            .show(ui, |ui| {
                                ui.label("Gateway user:");
                                ui.add(
                                    egui::TextEdit::singleline(
                                        &mut self.draft.advanced.gateway.username,
                                    )
                                    .desired_width(f32::INFINITY),
                                );
                                ui.end_row();
                                ui.label("Gateway pass:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.gateway_password_input)
                                        .password(true)
                                        .desired_width(f32::INFINITY),
                                );
                                ui.end_row();
                            });
                    }
                    ui.checkbox(
                        &mut self.draft.advanced.gateway.use_rpch,
                        "Use RPC over HTTP (MS-RPCH)",
                    );
                }
            }
        });

        ui.add_space(8.0);

        // Clean collapsible extra power features (keeps tab uncluttered like mstsc!)
        if ui
            .button(if self.show_advanced_extra {
                "▴ Hide Extra & Tools"
            } else {
                "▾ Extra Options & Tools (NLA, /admin, Ping, Wake-on-LAN)"
            })
            .clicked()
        {
            self.show_advanced_extra = !self.show_advanced_extra;
        }

        if self.show_advanced_extra {
            ui.add_space(6.0);
            group_box(ui, "Security, Programs & Tools", dark, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.draft.advanced.enable_nla, "NLA / CredSSP");
                    ui.checkbox(&mut self.draft.advanced.enable_tls, "TLS");
                    ui.checkbox(&mut self.draft.advanced.admin_session, "/admin");
                    ui.checkbox(
                        &mut self.draft.advanced.restricted_admin,
                        "Restricted Admin",
                    );
                });
                egui::Grid::new("adv_extra_grid")
                    .num_columns(2)
                    .spacing([8.0, 5.0])
                    .show(ui, |ui| {
                        ui.label("Domain:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.draft.general.domain)
                                .hint_text("Optional")
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();

                        ui.label("Default port:");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::DragValue::new(&mut self.draft.general.port).range(1..=65535),
                            );
                            if ui.button("Ping").clicked() {
                                actions.push(LauncherAction::TestPing);
                            }
                            if let Some((ok, text)) = &self.ping_status {
                                let col = if *ok {
                                    Color32::from_rgb(35, 145, 75)
                                } else {
                                    Color32::from_rgb(205, 55, 55)
                                };
                                ui.label(RichText::new(text).color(col).small());
                            }
                        });
                        ui.end_row();

                        ui.label("Remote Guard:");
                        egui::ComboBox::from_id_salt("adv_rg")
                            .selected_text(self.draft.advanced.remote_guard.label())
                            .show_ui(ui, |ui| {
                                for &m in RemoteGuardSetting::ALL {
                                    ui.selectable_value(
                                        &mut self.draft.advanced.remote_guard,
                                        m,
                                        m.label(),
                                    );
                                }
                            });
                        ui.end_row();

                        ui.label("Start program:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.draft.advanced.alternate_shell)
                                .hint_text("Optional alternate shell")
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();

                        ui.label("Wake-on-LAN:");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.draft.mac_address)
                                    .hint_text("AA:BB:CC:DD:EE:FF")
                                    .desired_width(145.0),
                            );
                            if ui
                                .add_enabled(
                                    !self.draft.mac_address.trim().is_empty(),
                                    egui::Button::new("Wake"),
                                )
                                .clicked()
                            {
                                actions.push(LauncherAction::SendWol);
                            }
                        });
                        ui.end_row();

                        ui.label("Hyper-V VM ID:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.draft.advanced.vm_id)
                                .hint_text("Optional VM GUID")
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();
                    });
            });
        }
    }

    // ── Proxy Tab (SOCKS5 / SOCKS4 / SOCKS4a / HTTP / HTTPS) ─────────────────

    fn render_tab_proxy(
        &mut self,
        ui: &mut egui::Ui,
        store: &ProfileStore,
        actions: &mut Vec<LauncherAction>,
        dark: bool,
    ) {
        group_box(
            ui,
            "Outbound Proxy (SOCKS5 / SOCKS4 / HTTP / HTTPS)",
            dark,
            |ui| {
                // Quick paste URI bar for 1-click import of socks5://user:pass@host:port or host:port:user:pass
                ui.horizontal(|ui| {
                ui.label(RichText::new("Quick paste:").small().weak());
                let paste_w = (ui.available_width() - 62.0).max(150.0);
                let paste_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.proxy_uri_paste)
                        .password(store.mask_addresses)
                        .hint_text("socks5://user:pass@host:1080  or  host:port:user:pass")
                        .desired_width(paste_w),
                );
                let do_parse = ui.button("Apply").clicked()
                    || (paste_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                if do_parse && !self.proxy_uri_paste.trim().is_empty() {
                    if let Some(parsed) = parse_proxy_uri(&self.proxy_uri_paste) {
                        if let Some(k) = parsed.kind {
                            self.draft.advanced.proxy.kind = k;
                        } else if self.draft.advanced.proxy.kind == ProxyKind::None {
                            self.draft.advanced.proxy.kind = ProxyKind::Socks5;
                        }
                        self.draft.advanced.proxy.host = parsed.host;
                        if let Some(p) = parsed.port {
                            self.draft.advanced.proxy.port = p;
                        } else {
                            self.draft.advanced.proxy.port =
                                self.draft.advanced.proxy.kind.default_port();
                        }
                        if let Some(u) = parsed.username {
                            self.draft.advanced.proxy.username = u;
                        }
                        if let Some(pw) = parsed.password {
                            self.proxy_password_input = pw;
                        }
                        self.proxy_uri_paste.clear();
                        self.proxy_test_status = Some((
                            true,
                            format!(
                                "Applied {} proxy ({}).",
                                self.draft.advanced.proxy.kind.short_label(),
                                if store.mask_addresses {
                                    mask_host(&self.draft.advanced.proxy.display_endpoint())
                                } else {
                                    self.draft.advanced.proxy.display_endpoint()
                                }
                            ),
                        ));
                    } else {
                        self.proxy_test_status = Some((
                            false,
                            "Could not parse proxy string. Try socks5://host:1080 or http://user:pass@host:8080."
                                .to_owned(),
                        ));
                    }
                }
            });

                ui.add_space(8.0);
                let grid_val_w = (ui.available_width() - 98.0).max(160.0);
                egui::Grid::new("proxy_settings_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .min_col_width(86.0)
                    .max_col_width(grid_val_w)
                    .show(ui, |ui| {
                        ui.label("Proxy type:");
                        let prev_kind = self.draft.advanced.proxy.kind;
                        egui::ComboBox::from_id_salt("proxy_kind_combo")
                            .width(220.0_f32.min(grid_val_w))
                            .selected_text(self.draft.advanced.proxy.kind.label())
                            .show_ui(ui, |ui| {
                                for &k in ProxyKind::ALL {
                                    ui.selectable_value(
                                        &mut self.draft.advanced.proxy.kind,
                                        k,
                                        k.label(),
                                    );
                                }
                            });
                        if self.draft.advanced.proxy.kind != prev_kind {
                            self.proxy_test_status = None;
                            if self.draft.advanced.proxy.kind != ProxyKind::None
                                && (self.draft.advanced.proxy.port == 0
                                    || self.draft.advanced.proxy.port == prev_kind.default_port())
                            {
                                self.draft.advanced.proxy.port =
                                    self.draft.advanced.proxy.kind.default_port();
                            }
                        }
                        ui.end_row();

                        let enabled = self.draft.advanced.proxy.kind != ProxyKind::None;
                        ui.add_enabled_ui(enabled, |ui| {
                            ui.label("Proxy server:");
                        });
                        ui.add_enabled_ui(enabled, |ui| {
                            ui.allocate_ui_with_layout(
                                Vec2::new(grid_val_w, 22.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_max_width(grid_val_w);
                                    let host_w = (grid_val_w - 94.0).max(120.0);
                                    let host_resp = ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.draft.advanced.proxy.host,
                                        )
                                        .password(store.mask_addresses)
                                        .hint_text("host, host:port, or host:port:user:pass")
                                        .desired_width(host_w),
                                    );
                                    // Auto-split if the user pastes `host:port:user:pass`, `user:pass@host:port`,
                                    // or `socks5://user:pass@host:1080` straight into the Proxy server box!
                                    if host_resp.changed() {
                                        let before_host = self.draft.advanced.proxy.host.clone();
                                        let extracted_pw =
                                            self.draft.advanced.proxy.normalize_inline_host();
                                        if let Some(pw) = extracted_pw {
                                            self.proxy_password_input = pw;
                                        }
                                        if self.draft.advanced.proxy.host != before_host {
                                            self.proxy_test_status = Some((
                                                true,
                                                format!(
                                                    "Auto-parsed {} proxy ({}).",
                                                    self.draft.advanced.proxy.kind.short_label(),
                                                    if store.mask_addresses {
                                                        mask_host(
                                                            &self
                                                                .draft
                                                                .advanced
                                                                .proxy
                                                                .display_endpoint(),
                                                        )
                                                    } else {
                                                        self.draft.advanced.proxy.display_endpoint()
                                                    }
                                                ),
                                            ));
                                        }
                                    }
                                    ui.label("Port:");
                                    ui.add(
                                        egui::DragValue::new(&mut self.draft.advanced.proxy.port)
                                            .range(1..=65535),
                                    );
                                },
                            );
                        });
                        ui.end_row();

                        let user_lbl = if self.draft.advanced.proxy.kind == ProxyKind::Socks4 {
                            "UserID:"
                        } else {
                            "Username:"
                        };
                        ui.add_enabled_ui(enabled, |ui| {
                            ui.label(user_lbl);
                        });
                        ui.add_enabled_ui(enabled, |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.draft.advanced.proxy.username)
                                    .password(store.mask_addresses)
                                    .hint_text("Optional")
                                    .desired_width(grid_val_w),
                            );
                        });
                        ui.end_row();

                        if self.draft.advanced.proxy.kind != ProxyKind::Socks4 {
                            ui.add_enabled_ui(enabled, |ui| {
                                ui.label("Password:");
                            });
                            ui.add_enabled_ui(enabled, |ui| {
                                ui.allocate_ui_with_layout(
                                    Vec2::new(grid_val_w, 22.0),
                                    Layout::left_to_right(Align::Center),
                                    |ui| {
                                        ui.set_max_width(grid_val_w);
                                        let pw_w = (grid_val_w - 52.0).max(120.0);
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.proxy_password_input,
                                            )
                                            .password(!self.proxy_show_password)
                                            .hint_text(if self.proxy_password_loaded_from_keyring {
                                                "Saved in OS Keyring"
                                            } else {
                                                "Optional (stored in OS Keyring)"
                                            })
                                            .desired_width(pw_w),
                                        );
                                        let eye = if self.proxy_show_password {
                                            "Hide"
                                        } else {
                                            "Show"
                                        };
                                        if ui.button(eye).clicked() {
                                            self.proxy_show_password = !self.proxy_show_password;
                                        }
                                    },
                                );
                            });
                            ui.end_row();
                        }
                    });

                if self.draft.advanced.proxy.kind == ProxyKind::Https {
                    ui.add_space(4.0);
                    ui.checkbox(
                        &mut self.draft.advanced.proxy.accept_invalid_cert,
                        "Allow self-signed / untrusted HTTPS proxy certificate",
                    );
                }

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let can_test = self.draft.advanced.proxy.is_enabled();
                    if ui
                        .add_enabled(can_test, egui::Button::new("Test Proxy"))
                        .on_hover_text(
                            "Connect through this proxy to the remote computer (or test proxy reachability if Computer is blank)",
                        )
                        .clicked()
                    {
                        actions.push(LauncherAction::TestProxy);
                    }
                    if self.proxy_password_loaded_from_keyring
                        && ui.small_button("Clear saved proxy pass").clicked()
                    {
                        actions.push(LauncherAction::ClearSavedProxyPassword);
                    }
                });
                if let Some((ok, text)) = &self.proxy_test_status {
                    ui.add_space(4.0);
                    let col = if *ok {
                        Color32::from_rgb(40, 165, 90)
                    } else {
                        Color32::from_rgb(220, 70, 70)
                    };
                    ui.add(egui::Label::new(RichText::new(text).color(col).small()).wrap());
                }

                ui.add_space(6.0);
                ui.label(
                RichText::new(
                    "SOCKS5 and SOCKS4a resolve remote hostnames through the proxy (zero DNS leak). Proxy passwords are saved securely in your OS Keyring, never in plain text.",
                )
                .weak()
                .size(11.0),
            );
            },
        );
    }
}

/// Renders a crisp Windows-style titled group box (`Logon settings`, `Connection settings`, etc.).
fn group_box(ui: &mut egui::Ui, title: &str, dark: bool, content: impl FnOnce(&mut egui::Ui)) {
    let border = if dark {
        Color32::from_rgb(68, 74, 88)
    } else {
        Color32::from_rgb(212, 212, 212)
    };
    let title_col = if dark {
        Color32::from_rgb(160, 195, 245)
    } else {
        Color32::from_rgb(0, 70, 175)
    };

    ui.label(RichText::new(title).color(title_col).strong().size(12.0));
    Frame::new()
        .stroke(Stroke::new(1.0, border))
        .corner_radius(3.0)
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui);
        });
}
