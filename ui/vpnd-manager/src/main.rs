mod picker;

use picker::{PickOutcome, PickerKind};
use slint::{Color, ComponentHandle, ModelRc, SharedString, VecModel};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vpnd_core::{RgbaColor, ThemeConfig, VpndAdmin, VpndClient};

slint::include_modules!();

#[derive(Debug, Default)]
struct CliOpts {
    import_path: Option<PathBuf>,
    theme_path: Option<PathBuf>,
    renderer: Option<String>,
    fallback_picker: bool,
    ssd_mode: bool,
    measure_startup: bool,
}

fn parse_cli() -> CliOpts {
    let mut opts = CliOpts::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--import" => opts.import_path = args.next().map(PathBuf::from),
            "--theme" => opts.theme_path = args.next().map(PathBuf::from),
            "--renderer" => opts.renderer = args.next(),
            "--fallback-picker" => opts.fallback_picker = true,
            "--ssd" => opts.ssd_mode = true,
            "--measure-startup" => opts.measure_startup = true,
            _ => {}
        }
    }
    opts
}

fn to_slint_color(c: RgbaColor) -> Color {
    Color::from_argb_u8(c.a, c.r, c.g, c.b)
}

fn apply_theme_to_ui(ui: &AppWindow, cfg: &ThemeConfig, warnings: &[String], backend_label: &str) {
    let g = ui.global::<Theme>();
    let parse_or = |hex: &str, fb: RgbaColor| RgbaColor::parse_hex(hex).unwrap_or(fb);
    let fb_dark = RgbaColor {
        r: 30,
        g: 34,
        b: 42,
        a: 255,
    };

    g.set_window_bg(to_slint_color(cfg.parsed_window_bg().unwrap_or(fb_dark)));
    g.set_sidebar_bg(to_slint_color(cfg.parsed_sidebar_bg().unwrap_or(fb_dark)));
    g.set_card_bg(to_slint_color(cfg.parsed_card_bg().unwrap_or(fb_dark)));
    g.set_card_hover_bg(to_slint_color(cfg.parsed_card_hover_bg().unwrap_or(fb_dark)));
    g.set_border_subtle(to_slint_color(parse_or(&cfg.colors.border_subtle, fb_dark)));
    g.set_text_primary(to_slint_color(parse_or(&cfg.colors.text_primary, fb_dark)));
    g.set_text_secondary(to_slint_color(parse_or(&cfg.colors.text_secondary, fb_dark)));
    g.set_text_muted(to_slint_color(parse_or(&cfg.colors.text_muted, fb_dark)));
    g.set_accent(to_slint_color(parse_or(&cfg.colors.accent, fb_dark)));
    g.set_accent_hover(to_slint_color(parse_or(&cfg.colors.accent_hover, fb_dark)));
    g.set_status_ok(to_slint_color(parse_or(&cfg.colors.status_ok, fb_dark)));
    g.set_status_warn(to_slint_color(parse_or(&cfg.colors.status_warn, fb_dark)));
    g.set_status_err(to_slint_color(parse_or(&cfg.colors.status_err, fb_dark)));

    g.set_backdrop_blur_px(cfg.surface.backdrop_blur_px);
    g.set_window_radius_px(cfg.surface.window_radius_px);
    g.set_card_radius_px(cfg.surface.card_radius_px);
    g.set_border_width_px(cfg.surface.border_width_px);
    g.set_base_font_size(cfg.typography.base_font_size_px);
    g.set_compact_density(cfg.typography.compact_density);
    g.set_theme_name(SharedString::from(cfg.meta.name.as_str()));
    g.set_appearance_mode(SharedString::from(cfg.meta.appearance.as_str()));
    g.set_active_backend(SharedString::from(backend_label));

    let metrics = format!(
        "win_alpha={:.2} sidebar_alpha={:.2} card_alpha={:.2} blur={:.0}px radius={:.0}px font={:.0}px",
        cfg.surface.window_opacity,
        cfg.surface.sidebar_opacity,
        cfg.surface.card_opacity,
        cfg.surface.backdrop_blur_px,
        cfg.surface.window_radius_px,
        cfg.typography.base_font_size_px
    );
    ui.set_theme_metrics_text(SharedString::from(metrics));
    if !warnings.is_empty() {
        ui.set_theme_status_ok(true);
        ui.set_theme_status_text(SharedString::from(format!(
            "Applied '{}' (clamped: {})",
            cfg.meta.name,
            warnings.join("; ")
        )));
    }
}

fn refresh_daemon_state(ui: &AppWindow, client: &VpndClient) {
    match client.status() {
        Ok(st) => {
            ui.set_daemon_online(true);
            let fw = if st.firewall_ok {
                format!("ACTIVE (lvl {})", st.direct_cgroup_level.unwrap_or(0))
            } else {
                st.firewall_error
                    .unwrap_or_else(|| "ERROR".to_owned())
            };
            ui.set_daemon_status_text(SharedString::from(format!(
                "Connected · {} active app(s)",
                st.active_units.len()
            )));
            ui.set_global_route_text(SharedString::from(st.effective_global));
            ui.set_firewall_text(SharedString::from(fw));
            ui.set_profiles_count_text(SharedString::from(format!(
                "{} ({})",
                st.profiles.len(),
                if st.profiles.is_empty() {
                    "none".to_owned()
                } else {
                    st.profiles.join(", ")
                }
            )));
        }
        Err(err) => {
            ui.set_daemon_online(false);
            ui.set_daemon_status_text(SharedString::from(format!("Offline ({err})")));
            ui.set_global_route_text(SharedString::from("-"));
            ui.set_firewall_text(SharedString::from("unavailable"));
            ui.set_profiles_count_text(SharedString::from("-"));
        }
    }
}

fn load_and_preview_conf(
    ui: &AppWindow,
    admin: &VpndAdmin,
    client: &VpndClient,
    path: &Path,
    source_label: &str,
) {
    ui.set_active_tab(1);
    ui.set_preview_file_path(SharedString::from(format!(
        "{} ({source_label})",
        path.display()
    )));

    match admin.validate_profile_file(path, None) {
        Ok(res) => {
            ui.set_preview_error(SharedString::from(""));
            ui.set_preview_loaded(true);
            let suggested = res.suggested_name.clone().unwrap_or_else(|| "-".to_owned());
            let existing = client
                .get_profiles()
                .map(|p| p.profiles.into_iter().filter_map(|m| m.name).collect::<Vec<_>>())
                .unwrap_or_default();
            let collision = if existing.iter().any(|n| n == &suggested) {
                "already exists on host (would require --overwrite)"
            } else {
                ""
            };
            ui.set_preview_suggested_name(SharedString::from(suggested));
            ui.set_preview_collision_note(SharedString::from(collision));

            if let Some(meta) = res.profile {
                ui.set_preview_pubkey(SharedString::from(
                    meta.interface_public_key.unwrap_or_else(|| "-".to_owned()),
                ));
                ui.set_preview_addresses(SharedString::from(if meta.addresses.is_empty() {
                    "-".to_owned()
                } else {
                    meta.addresses.join(", ")
                }));
                ui.set_preview_dns(SharedString::from(if meta.dns.is_empty() {
                    "None".to_owned()
                } else {
                    meta.dns.join(", ")
                }));
                ui.set_preview_mtu(SharedString::from(meta.mtu.to_string()));
                ui.set_preview_listen_port(SharedString::from(
                    meta.listen_port
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "Auto".to_owned()),
                ));

                let mut eps: Vec<String> = meta
                    .endpoints_v4
                    .iter()
                    .map(|e| format!("{}:{}", e.ip, e.port))
                    .collect();
                eps.extend(meta.endpoints_v6.iter().map(|e| format!("[{}]:{}", e.ip, e.port)));
                ui.set_preview_endpoints(SharedString::from(if eps.is_empty() {
                    "-".to_owned()
                } else {
                    eps.join(", ")
                }));

                let peers_summary = if meta.peers.is_empty() {
                    "-".to_owned()
                } else {
                    meta.peers
                        .iter()
                        .enumerate()
                        .map(|(i, p)| {
                            format!(
                                "#{} key={} allowed={}",
                                i + 1,
                                p.public_key.as_deref().unwrap_or("-"),
                                p.allowed_ips.join(",")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" | ")
                };
                ui.set_preview_peers_summary(SharedString::from(peers_summary));
                ui.set_preview_private_key_badge(SharedString::from(if meta.has_private_key {
                    "PrivateKey: Present (Hidden)"
                } else {
                    "PrivateKey: Missing"
                }));
                ui.set_preview_psk_badge(SharedString::from(if meta.has_preshared_key {
                    "PresharedKey: Present (Hidden)"
                } else {
                    "PresharedKey: None"
                }));
            }

            ui.set_preview_stripped(SharedString::from(if res.stripped_directives.is_empty() {
                "None".to_owned()
            } else {
                res.stripped_directives.join(", ")
            }));
            ui.set_preview_warnings(SharedString::from(if res.warnings.is_empty() {
                "None".to_owned()
            } else {
                res.warnings.join("; ")
            }));
        }
        Err(err) => {
            ui.set_preview_loaded(false);
            ui.set_preview_error(SharedString::from(err.to_string()));
        }
    }
}

fn populate_fallback_dir(ui: &AppWindow, dir: &Path, kind: PickerKind) {
    ui.set_fallback_current_dir(SharedString::from(dir.display().to_string()));
    ui.set_fallback_error(SharedString::from(""));
    let mut entries = Vec::new();
    if let Ok(read_dir) = std::fs::read_dir(dir) {
        let mut items: Vec<(bool, String, PathBuf)> = read_dir
            .filter_map(|res| res.ok())
            .filter_map(|ent| {
                let path = ent.path();
                let name = ent.file_name().to_string_lossy().to_string();
                let is_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
                if !is_dir {
                    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                    match kind {
                        PickerKind::OpenConf if ext != "conf" => return None,
                        PickerKind::OpenTheme | PickerKind::SaveTheme if ext != "toml" => {
                            return None;
                        }
                        _ => {}
                    }
                }
                Some((!is_dir, name, path))
            })
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase())));
        for (not_dir, name, path) in items {
            entries.push(FallbackEntry {
                name: SharedString::from(name),
                is_dir: !not_dir,
                path: SharedString::from(path.display().to_string()),
            });
        }
    }
    let model = Rc::new(VecModel::from(entries));
    ui.set_fallback_entries(ModelRc::from(model));
}

fn detect_backend_label(cli_renderer: Option<&str>) -> String {
    if let Some(r) = cli_renderer {
        return format!("winit-{r}");
    }
    if let Ok(env_val) = std::env::var("SLINT_BACKEND") {
        if !env_val.trim().is_empty() {
            return env_val;
        }
    }
    if cfg!(feature = "skia") {
        "winit-skia (auto)".to_owned()
    } else if cfg!(feature = "femtovg") {
        "winit-femtovg (auto)".to_owned()
    } else {
        "winit (auto)".to_owned()
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let opts = parse_cli();

    if let Some(ref renderer) = opts.renderer {
        let target = match renderer.as_str() {
            "femtovg" => "winit-femtovg",
            "skia" => "winit-skia",
            other => other,
        };
        slint::BackendSelector::new()
            .backend_name(target.into())
            .select()?;
    }

    let backend_label = detect_backend_label(opts.renderer.as_deref());
    let ui = AppWindow::new()?;
    ui.global::<Theme>().set_ssd_mode(opts.ssd_mode);

    let initial_theme = if let Some(ref tpath) = opts.theme_path {
        match ThemeConfig::load_from_file(tpath) {
            Ok(validated) => {
                ui.set_theme_status_ok(true);
                ui.set_theme_status_text(SharedString::from(format!(
                    "Loaded theme from {}",
                    tpath.display()
                )));
                validated
            }
            Err(err) => {
                ui.set_theme_status_ok(false);
                ui.set_theme_status_text(SharedString::from(err.to_string()));
                ThemeConfig::macos_dark_default().validate_and_clamp()?
            }
        }
    } else {
        ThemeConfig::macos_dark_default().validate_and_clamp()?
    };

    let current_theme = Arc::new(Mutex::new(initial_theme.config.clone()));
    apply_theme_to_ui(
        &ui,
        &initial_theme.config,
        &initial_theme.warnings,
        &backend_label,
    );

    let client = VpndClient::system();
    let admin = VpndAdmin::default();
    refresh_daemon_state(&ui, &client);

    if let Some(ref import_path) = opts.import_path {
        load_and_preview_conf(&ui, &admin, &client, import_path, "CLI --import");
    }

    // Window controls
    {
        let weak = ui.as_weak();
        ui.on_close_window(move || {
            if let Some(app) = weak.upgrade() {
                let _ = app.hide();
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_minimize_window(move || {
            if let Some(app) = weak.upgrade() {
                app.window().set_minimized(true);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_toggle_maximize_window(move || {
            if let Some(app) = weak.upgrade() {
                let next = !app.window().is_maximized();
                app.window().set_maximized(next);
                app.set_window_maximized(next);
            }
        });
    }

    // Refresh daemon RPC
    {
        let weak = ui.as_weak();
        let client_c = client.clone();
        ui.on_refresh_daemon(move || {
            if let Some(app) = weak.upgrade() {
                refresh_daemon_state(&app, &client_c);
            }
        });
    }

    // Shared fallback modal state
    let fallback_kind = Arc::new(Mutex::new(PickerKind::OpenConf));
    let fallback_dir = Arc::new(Mutex::new(
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
    ));

    let open_builtin_fallback = {
        let weak = ui.as_weak();
        let fk = Arc::clone(&fallback_kind);
        let fd = Arc::clone(&fallback_dir);
        move |kind: PickerKind, note: Option<String>| {
            if let Some(app) = weak.upgrade() {
                *fk.lock().unwrap() = kind;
                let dir = fd.lock().unwrap().clone();
                let (title, save_mode, default_input) = match kind {
                    PickerKind::OpenConf => ("Choose WireGuard .conf", false, String::new()),
                    PickerKind::OpenTheme => ("Import Theme Config", false, String::new()),
                    PickerKind::SaveTheme => (
                        "Export Theme Config",
                        true,
                        dir.join("vpnd-theme.toml").display().to_string(),
                    ),
                };
                app.set_fallback_title(SharedString::from(title));
                app.set_fallback_save_mode(save_mode);
                app.set_fallback_path_input(SharedString::from(default_input));
                populate_fallback_dir(&app, &dir, kind);
                if let Some(msg) = note {
                    app.set_fallback_error(SharedString::from(msg));
                }
                app.set_fallback_visible(true);
            }
        }
    };

    // Fallback modal interactions
    {
        let weak = ui.as_weak();
        let fk = Arc::clone(&fallback_kind);
        let fd = Arc::clone(&fallback_dir);
        ui.on_fallback_up(move || {
            if let Some(app) = weak.upgrade() {
                let mut dir = fd.lock().unwrap();
                if let Some(parent) = dir.parent() {
                    *dir = parent.to_path_buf();
                }
                let kind = *fk.lock().unwrap();
                populate_fallback_dir(&app, &dir, kind);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let fk = Arc::clone(&fallback_kind);
        let fd = Arc::clone(&fallback_dir);
        ui.on_fallback_entry_clicked(move |path_str, is_dir| {
            if let Some(app) = weak.upgrade() {
                let path = PathBuf::from(path_str.as_str());
                if is_dir {
                    *fd.lock().unwrap() = path.clone();
                    let kind = *fk.lock().unwrap();
                    populate_fallback_dir(&app, &path, kind);
                } else {
                    app.set_fallback_path_input(path_str);
                    app.set_fallback_error(SharedString::from(""));
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_fallback_cancel(move || {
            if let Some(app) = weak.upgrade() {
                app.set_fallback_visible(false);
            }
        });
    }

    // Complete chosen path action
    let handle_picked_path = {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        let admin_c = admin.clone();
        let client_c = client.clone();
        move |kind: PickerKind, path: PathBuf, via: &'static str| {
            if let Some(app) = weak.upgrade() {
                match kind {
                    PickerKind::OpenConf => {
                        load_and_preview_conf(&app, &admin_c, &client_c, &path, via);
                    }
                    PickerKind::OpenTheme => match ThemeConfig::load_from_file(&path) {
                        Ok(validated) => {
                            *theme_arc.lock().unwrap() = validated.config.clone();
                            app.set_theme_status_ok(true);
                            app.set_theme_status_text(SharedString::from(format!(
                                "Imported '{}' from {} ({via})",
                                validated.config.meta.name,
                                path.display()
                            )));
                            apply_theme_to_ui(
                                &app,
                                &validated.config,
                                &validated.warnings,
                                &backend_lbl,
                            );
                        }
                        Err(err) => {
                            app.set_theme_status_ok(false);
                            app.set_theme_status_text(SharedString::from(format!(
                                "Theme import failed: {err}"
                            )));
                        }
                    },
                    PickerKind::SaveTheme => {
                        let cfg = theme_arc.lock().unwrap().clone();
                        match cfg.save_to_file(&path) {
                            Ok(()) => {
                                app.set_theme_status_ok(true);
                                app.set_theme_status_text(SharedString::from(format!(
                                    "Exported '{}' to {} ({via})",
                                    cfg.meta.name,
                                    path.display()
                                )));
                            }
                            Err(err) => {
                                app.set_theme_status_ok(false);
                                app.set_theme_status_text(SharedString::from(format!(
                                    "Theme export failed: {err}"
                                )));
                            }
                        }
                    }
                }
            }
        }
    };

    {
        let weak = ui.as_weak();
        let fk = Arc::clone(&fallback_kind);
        let handler = handle_picked_path.clone();
        ui.on_fallback_confirm(move |raw_path| {
            let trimmed = raw_path.trim();
            if trimmed.is_empty() {
                if let Some(app) = weak.upgrade() {
                    app.set_fallback_error(SharedString::from("Please enter or choose a file path."));
                }
                return;
            }
            let path = PathBuf::from(trimmed);
            let kind = *fk.lock().unwrap();
            if kind != PickerKind::SaveTheme && !path.is_file() {
                if let Some(app) = weak.upgrade() {
                    app.set_fallback_error(SharedString::from(format!(
                        "Not a readable file: {}",
                        path.display()
                    )));
                }
                return;
            }
            if let Some(app) = weak.upgrade() {
                app.set_fallback_visible(false);
            }
            handler(kind, path, "built-in Slint fallback");
        });
    }

    let spawn_picker = {
        let weak = ui.as_weak();
        let fd = Arc::clone(&fallback_dir);
        let open_builtin = open_builtin_fallback.clone();
        let handler = handle_picked_path.clone();
        let force_fallback = opts.fallback_picker;
        move |kind: PickerKind, explicit_fallback: bool| {
            let start_dir = fd.lock().unwrap().clone();
            let weak_c = weak.clone();
            let open_b = open_builtin.clone();
            let h = handler.clone();
            let use_fb = force_fallback || explicit_fallback;
            std::thread::spawn(move || {
                let outcome = if use_fb {
                    picker::pick_via_zenity_or_builtin(kind, Some(&start_dir))
                } else {
                    picker::pick_via_portal(kind, Some(&start_dir))
                };
                let _ = slint::invoke_from_event_loop(move || match outcome {
                    PickOutcome::Selected { path, via } => h(kind, path, via),
                    PickOutcome::Cancelled => {
                        if let Some(app) = weak_c.upgrade() {
                            if kind == PickerKind::OpenConf {
                                app.set_preview_error(SharedString::from("File selection cancelled."));
                            } else {
                                app.set_theme_status_text(SharedString::from("Theme dialog cancelled."));
                            }
                        }
                    }
                    PickOutcome::UseBuiltinFallback { reason } => open_b(kind, Some(reason)),
                });
            });
        }
    };

    {
        let sp = spawn_picker.clone();
        ui.on_import_theme_portal(move || sp(PickerKind::OpenTheme, false));
    }
    {
        let sp = spawn_picker.clone();
        ui.on_export_theme_portal(move || sp(PickerKind::SaveTheme, false));
    }
    {
        let ob = open_builtin_fallback.clone();
        ui.on_import_theme_fallback(move || ob(PickerKind::OpenTheme, None));
    }
    {
        let ob = open_builtin_fallback.clone();
        ui.on_export_theme_fallback(move || ob(PickerKind::SaveTheme, None));
    }
    {
        let sp = spawn_picker.clone();
        ui.on_pick_conf_portal(move || sp(PickerKind::OpenConf, false));
    }
    {
        let sp = spawn_picker.clone();
        ui.on_pick_conf_fallback(move || sp(PickerKind::OpenConf, true));
    }

    if opts.measure_startup {
        let weak = ui.as_weak();
        let timer = slint::Timer::default();
        timer.start(slint::TimerMode::SingleShot, Duration::from_millis(16), move || {
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            println!("vpnd-manager ({backend_label}) startup_ms={ms:.2}");
            if let Some(app) = weak.upgrade() {
                let _ = app.hide();
            }
        });
        ui.run()?;
        return Ok(());
    }

    ui.run()?;
    Ok(())
}
