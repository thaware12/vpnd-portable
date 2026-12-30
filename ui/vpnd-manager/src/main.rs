mod picker;
mod state;

use picker::{PickOutcome, PickerKind};
use slint::{Color, ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vpnd_core::theme::{ThemeAccent, ThemeDensity};
use vpnd_core::{
    EmergencyNicScope, MasterStateKind, PortSpec, RgbaColor, SingleInstancePolicy, StatusResponse,
    ThemeAppearance, ThemeConfig, ValidatedTheme, VpndAdmin, VpndClient, copy_text_cli_fallback,
    read_master_snapshot, resolve_system_bin, validate_app_id, validate_direct_dns_entry,
    validate_multi_instance_app, validate_port_str, validate_profile_name, validate_service_policy,
    validate_service_unit_name, validate_terminal_spec,
};

use state::{
    ControllerState, apply_state_to_ui, check_profile_collision, compute_toggled_lan_port_update,
    default_theme_config_path, fetch_all_bundle, fmt_bytes, merge_bundle, populate_fallback_dir,
    route_opt_eq, sync_apps_list_to_ui, sync_autostart_draft_to_ui, sync_config_draft_to_ui,
    sync_logs_to_ui, sync_services_to_ui, update_model_in_place,
};

slint::include_modules!();

#[derive(Debug, Default, PartialEq, Eq)]
struct CliOpts {
    import_path: Option<PathBuf>,
    theme_path: Option<PathBuf>,
    renderer: Option<String>,
    initial_tab: Option<i32>,
    fallback_picker: bool,
    ssd_mode: bool,
    measure_startup: bool,
    initial_size: Option<(u32, u32)>,
    pick_mode: bool,
    panel_mode: bool,
    app_id: Option<String>,
    app_name: Option<String>,
    show_help: bool,
    show_version: bool,
}

fn parse_tab_arg(val: &str) -> Option<i32> {
    match val.trim().to_ascii_lowercase().as_str() {
        "overview" => Some(0),
        "apps" | "applications" => Some(1),
        "profiles" | "vpn" => Some(2),
        "settings" => Some(3),
        "external" | "separated" => Some(4),
        "diagnostics" | "diag" | "logs" => Some(5),
        "services" => Some(6),
        _ => None,
    }
}

fn parse_cli_invocation<I>(args: I) -> CliOpts
where
    I: IntoIterator<Item = String>,
{
    let mut it = args.into_iter();
    let argv0 = it.next().unwrap_or_default();
    let mut opts = parse_cli_from(it);
    if let Some(bin_name) = Path::new(&argv0).file_name().and_then(|s| s.to_str())
        && matches!(bin_name, "vpnd-picker" | "vpn-picker")
        && !opts.panel_mode
    {
        opts.pick_mode = true;
    }
    opts
}

fn parse_size_arg(val: &str) -> Option<(u32, u32)> {
    let lower = val.trim().to_ascii_lowercase();
    let (w_str, h_str) = lower.split_once('x')?;
    let w: u32 = w_str.trim().parse().ok()?;
    let h: u32 = h_str.trim().parse().ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    Some((w.clamp(320, 3840), h.clamp(240, 2160)))
}

fn parse_cli_from<I>(args: I) -> CliOpts
where
    I: IntoIterator<Item = String>,
{
    let mut opts = CliOpts::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => opts.show_help = true,
            "-V" | "--version" => opts.show_version = true,
            "--import" => opts.import_path = it.next().map(PathBuf::from),
            "--theme" => opts.theme_path = it.next().map(PathBuf::from),
            "--renderer" => opts.renderer = it.next(),
            "--tab" => opts.initial_tab = it.next().and_then(|v| parse_tab_arg(&v)),
            "--fallback-picker" => opts.fallback_picker = true,
            "--ssd" => opts.ssd_mode = true,
            "--measure-startup" => opts.measure_startup = true,
            "--size" => opts.initial_size = it.next().and_then(|v| parse_size_arg(&v)),
            "--pick" => opts.pick_mode = true,
            "--panel" => opts.panel_mode = true,
            "--app-id" => opts.app_id = it.next(),
            "--app-name" => opts.app_name = it.next(),
            _ => {}
        }
    }
    opts
}

fn print_help() {
    println!(
        "vpnd-manager {}\n\
         Stage-2 Desktop Manager, Route Picker & Panel for vpnd-portable\n\n\
         USAGE:\n\
           vpnd-manager [OPTIONS]\n\
           vpnd-picker --app-id <ID> [--app-name <NAME>] [OPTIONS]\n\n\
         OPTIONS:\n\
           --tab <TAB>          Initial tab (overview|apps|profiles|settings|external|diagnostics|services)\n\
           --import <PATH>      Open Profiles tab and preview a WireGuard .conf file\n\
           --theme <PATH>       Load a validated theme.toml override\n\
           --renderer <NAME>    Override Slint renderer (skia|femtovg; default: winit-skia)\n\
           --fallback-picker    Force zenity / built-in Slint file picker instead of XDG portal\n\
           --ssd                Use server-side WM decorations instead of frameless macOS CSD\n\
           --pick               Launch lightweight per-app Route Picker (also via vpnd-picker symlink)\n\
           --panel              Launch compact floating VPN Controller quick panel\n\
           --app-id <ID>        Target application ID for --pick mode\n\
           --app-name <NAME>    Display name for --pick mode\n\
           --size <WxH>         Set initial window size in logical pixels (e.g. 820x620)\n\
           --measure-startup    Measure startup latency and exit\n\
           -h, --help           Print help\n\
           -V, --version        Print version",
        env!("CARGO_PKG_VERSION")
    );
}

fn to_slint_color(c: RgbaColor) -> Color {
    Color::from_argb_u8(c.a, c.r, c.g, c.b)
}

fn detect_backend_label(cli_renderer: Option<&str>) -> String {
    if let Some(r) = cli_renderer {
        return format!("winit-{r}");
    }
    if let Ok(env_val) = std::env::var("SLINT_BACKEND")
        && !env_val.trim().is_empty()
    {
        return env_val;
    }
    if cfg!(feature = "skia") {
        "winit-skia (default)".to_owned()
    } else if cfg!(feature = "femtovg") {
        "winit-femtovg".to_owned()
    } else {
        "winit".to_owned()
    }
}

fn select_renderer(cli_renderer: Option<&str>) -> String {
    if let Some(r) = cli_renderer {
        let target = match r {
            "femtovg" => "winit-femtovg",
            "skia" => "winit-skia",
            other => other,
        };
        if let Err(err) = slint::BackendSelector::new()
            .backend_name(target.into())
            .select()
        {
            eprintln!("Warning: renderer '{target}' unavailable ({err}); falling back to default");
            return detect_backend_label(None);
        }
        return target.to_owned();
    }

    if let Ok(env_val) = std::env::var("SLINT_BACKEND")
        && !env_val.trim().is_empty()
    {
        return env_val;
    }

    if cfg!(feature = "skia")
        && slint::BackendSelector::new()
            .backend_name("winit-skia".into())
            .select()
            .is_ok()
    {
        return "winit-skia (default)".to_owned();
    }

    detect_backend_label(None)
}

fn apply_theme_globals(g: Theme<'_>, cfg: &ThemeConfig, backend_label: &str, ssd_mode: bool) {
    let r = cfg.resolve();

    g.set_ssd_mode(ssd_mode);
    g.set_window_bg(to_slint_color(r.window_bg));
    g.set_sidebar_bg(to_slint_color(r.sidebar_bg));
    g.set_card_bg(to_slint_color(r.card_bg));
    g.set_card_elevated_bg(to_slint_color(r.card_elevated_bg));
    g.set_card_hover_bg(to_slint_color(r.card_hover_bg));
    g.set_input_bg(to_slint_color(r.input_bg));
    g.set_glass_pill_bg(to_slint_color(r.glass_pill_bg));
    g.set_border_subtle(to_slint_color(r.border_subtle));
    g.set_border_strong(to_slint_color(r.border_strong));
    g.set_rim_highlight(to_slint_color(r.rim_highlight));
    g.set_shadow_color(to_slint_color(r.shadow_color));
    g.set_text_primary(to_slint_color(r.text_primary));
    g.set_text_secondary(to_slint_color(r.text_secondary));
    g.set_text_muted(to_slint_color(r.text_muted));
    g.set_accent(to_slint_color(r.accent));
    g.set_accent_hover(to_slint_color(r.accent_hover));
    g.set_accent_soft(to_slint_color(r.accent_soft));
    g.set_on_accent(to_slint_color(r.on_accent));
    g.set_status_ok(to_slint_color(r.status_ok));
    g.set_status_warn(to_slint_color(r.status_warn));
    g.set_status_err(to_slint_color(r.status_err));

    g.set_backdrop_blur_px(r.backdrop_blur_px);
    g.set_window_radius_px(r.window_radius_px);
    g.set_card_radius_px(r.card_radius_px);
    g.set_control_radius_px(r.control_radius_px);
    g.set_border_width_px(r.border_width_px);
    g.set_base_font_size(r.base_font_size_px);
    g.set_compact_density(r.compact_density);
    g.set_glass_accents(r.glass_accents);
    g.set_is_dark(r.is_dark);
    g.set_window_opacity(r.window_opacity);
    g.set_corner_radius_val(r.corner_radius);
    g.set_theme_name(SharedString::from(r.theme_name.as_str()));
    g.set_appearance_mode(SharedString::from(r.mode_label.as_str()));
    g.set_accent_key(SharedString::from(r.accent_key.as_str()));
    g.set_density_mode(SharedString::from(r.density_label.as_str()));
    g.set_active_backend(SharedString::from(backend_label));
    g.on_route_index(|opts, key| {
        let target = key.as_str();
        opts.iter()
            .position(|item| item.key.as_str() == target)
            .map(|i| i as i32)
            .unwrap_or(-1)
    });
}

fn load_startup_theme(
    explicit_path: Option<&Path>,
) -> Result<(ValidatedTheme, bool, String), Box<dyn std::error::Error>> {
    if let Some(tpath) = explicit_path {
        match ThemeConfig::load_from_file(tpath) {
            Ok(validated) => Ok((
                validated,
                true,
                format!("Loaded theme from {}", tpath.display()),
            )),
            Err(err) => Ok((
                ThemeConfig::macos_dark_default().validate_and_clamp()?,
                false,
                err.to_string(),
            )),
        }
    } else if let Some(persisted) = default_theme_config_path().filter(|p| p.is_file()) {
        match ThemeConfig::load_from_file(&persisted) {
            Ok(validated) => {
                let name = validated.config.resolve().theme_name;
                Ok((validated, true, format!("Loaded persisted theme '{name}'")))
            }
            Err(err) => Ok((
                ThemeConfig::macos_dark_default().validate_and_clamp()?,
                false,
                format!("Ignored invalid persisted theme ({err}); using default"),
            )),
        }
    } else {
        Ok((
            ThemeConfig::macos_dark_default().validate_and_clamp()?,
            true,
            "Using built-in macOS Dark · Blue preset (opaque).".to_owned(),
        ))
    }
}

fn apply_theme_to_ui(ui: &AppWindow, cfg: &ThemeConfig, warnings: &[String], backend_label: &str) {
    let ssd_mode = ui.global::<Theme>().get_ssd_mode();
    apply_theme_globals(ui.global::<Theme>(), cfg, backend_label, ssd_mode);

    let r = cfg.resolve();
    let metrics = format!(
        "mode={} accent={} radius={:.0}px density={} font={:.0}px glass={} opacity={:.2}",
        r.mode_label,
        cfg.accent.as_toml_str(),
        r.corner_radius,
        r.density_label,
        r.base_font_size_px,
        if r.glass_accents { "on" } else { "off" },
        r.window_opacity
    );
    ui.set_theme_metrics_text(SharedString::from(metrics));
    if !warnings.is_empty() {
        ui.set_theme_status_ok(true);
        ui.set_theme_status_text(SharedString::from(format!(
            "Applied '{}' ({})",
            r.theme_name,
            warnings.join("; ")
        )));
    }
}

fn apply_and_persist_theme_change(
    app: &AppWindow,
    current_theme: &Arc<Mutex<ThemeConfig>>,
    backend_label: &str,
    cli_override: bool,
    mutator: impl FnOnce(&mut ThemeConfig),
) {
    let mut next = {
        let guard = current_theme.lock().unwrap();
        guard.clone()
    };
    mutator(&mut next);
    match next.validate_and_clamp() {
        Ok(validated) => {
            *current_theme.lock().unwrap() = validated.config.clone();
            apply_theme_to_ui(app, &validated.config, &validated.warnings, backend_label);
            let name = validated.config.resolve().theme_name;
            if cli_override {
                app.set_theme_status_ok(true);
                app.set_theme_status_text(SharedString::from(format!(
                    "Applied '{name}' live (--theme CLI override active; export to save)"
                )));
            } else if let Some(dst) = default_theme_config_path() {
                match validated.config.save_to_file(&dst) {
                    Ok(()) => {
                        app.set_theme_status_ok(true);
                        app.set_theme_status_text(SharedString::from(format!(
                            "Applied '{name}' · saved to {}",
                            dst.display()
                        )));
                    }
                    Err(err) => {
                        app.set_theme_status_ok(false);
                        app.set_theme_status_text(SharedString::from(format!(
                            "Applied '{name}' (save failed: {err})"
                        )));
                    }
                }
            }
        }
        Err(err) => {
            app.set_theme_status_ok(false);
            app.set_theme_status_text(SharedString::from(err.to_string()));
        }
    }
}

fn load_and_preview_conf(
    ui: &AppWindow,
    st_arc: &Arc<Mutex<ControllerState>>,
    admin: &VpndAdmin,
    path: &Path,
    source_label: &str,
) {
    ui.set_active_tab(2);
    ui.set_preview_file_path(SharedString::from(format!(
        "{} ({source_label})",
        path.display()
    )));
    ui.set_profile_action_status(SharedString::from(""));

    match admin.validate_profile_file(path, None) {
        Ok(res) => {
            let suggested = res.suggested_name.clone().unwrap_or_default();
            let existing = st_arc.lock().unwrap().existing_profile_names.clone();
            let collision = check_profile_collision(&suggested, &existing);
            {
                let mut st = st_arc.lock().unwrap();
                st.preview_file_path = Some(path.to_path_buf());
            }

            ui.set_preview_error(SharedString::from(""));
            ui.set_preview_loaded(true);
            ui.set_import_name_input(SharedString::from(suggested.as_str()));
            ui.set_import_overwrite(false);
            ui.set_import_name_collision(collision);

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
                eps.extend(
                    meta.endpoints_v6
                        .iter()
                        .map(|e| format!("[{}]:{}", e.ip, e.port)),
                );
                ui.set_preview_endpoints(SharedString::from(if eps.is_empty() {
                    "-".to_owned()
                } else {
                    eps.join(", ")
                }));
                ui.set_preview_origin_host(SharedString::from(meta.origin_host.as_str()));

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
            st_arc.lock().unwrap().preview_file_path = None;
            ui.set_preview_loaded(false);
            ui.set_preview_error(SharedString::from(err.to_string()));
        }
    }
}

fn spawn_refresh(
    ui: &AppWindow,
    st_arc: &Arc<Mutex<ControllerState>>,
    client: &VpndClient,
    include_heavy: bool,
) {
    let weak = ui.as_weak();
    let st_c = Arc::clone(st_arc);
    let client_c = client.clone();
    let log_limit = st_arc.lock().unwrap().diag_log_limit;
    std::thread::spawn(move || {
        let bundle = fetch_all_bundle(&client_c, log_limit, include_heavy);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                let mut st = st_c.lock().unwrap();
                merge_bundle(&mut st, bundle);
                apply_state_to_ui(&app, &st);
            }
        });
    });
}

struct SettingsCommitRequest {
    cfg_to_save: Option<vpnd_core::VpndConfig>,
    auto_to_save: Option<(std::collections::BTreeMap<String, String>, Vec<String>)>,
    app_defaults: Vec<(&'static str, &'static str)>,
    preserve_unrelated_drafts: bool,
}

fn spawn_commit_settings(
    weak: slint::Weak<AppWindow>,
    st_c: Arc<Mutex<ControllerState>>,
    admin_c: VpndAdmin,
    client_c: VpndClient,
    req: SettingsCommitRequest,
) {
    let SettingsCommitRequest {
        cfg_to_save,
        auto_to_save,
        app_defaults,
        preserve_unrelated_drafts,
    } = req;
    let has_cfg = cfg_to_save.is_some();
    let has_auto = auto_to_save.is_some();
    if !has_cfg && !has_auto {
        return;
    }
    if let Some(app) = weak.upgrade() {
        app.set_admin_busy(true);
        if has_cfg {
            app.set_config_status_ok(true);
            app.set_config_status_text(SharedString::from(
                "Writing /etc/vpnd/config.json via pkexec vpn-admin…",
            ));
        }
        if has_auto {
            app.set_autostart_status_ok(true);
            app.set_autostart_status_text(SharedString::from(
                "Writing /etc/vpnd/autostart.json via pkexec vpn-admin…",
            ));
        }
    }

    std::thread::spawn(move || {
        let res_cfg = cfg_to_save.as_ref().map(|c| admin_c.write_config(c));
        let res_auto = auto_to_save
            .as_ref()
            .map(|(entries, profiles)| admin_c.write_autostart(entries, profiles));
        if res_cfg.as_ref().is_none_or(|r| r.is_ok()) {
            for (app_id, route) in &app_defaults {
                let _ = client_c.set_app_default(app_id, Some(route));
            }
        }
        let bundle = fetch_all_bundle(&client_c, 100, true);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                app.set_admin_busy(false);
                if let Some(res) = res_cfg {
                    match res {
                        Ok(w) => {
                            let mut st = st_c.lock().unwrap();
                            st.saved_config = w.config.clone();
                            if preserve_unrelated_drafts {
                                st.draft_config.lan_inbound_tcp_ports =
                                    w.config.lan_inbound_tcp_ports.clone();
                                st.draft_config.lan_inbound_udp_ports =
                                    w.config.lan_inbound_udp_ports.clone();
                                st.draft_config.auto_allow_container_lan_ports =
                                    w.config.auto_allow_container_lan_ports;
                                st.draft_config.auto_allow_external_services =
                                    w.config.auto_allow_external_services;
                                st.draft_config.notify_blocked_services =
                                    w.config.notify_blocked_services;
                            } else {
                                st.draft_config = w.config;
                            }
                            st.config_dirty = st.draft_config != st.saved_config;
                            app.set_config_status_ok(true);
                            app.set_config_status_text(SharedString::from(format!(
                                "Saved /etc/vpnd/config.json (daemon_reloaded={}).",
                                w.reloaded
                            )));
                        }
                        Err(err) => {
                            app.set_config_status_ok(false);
                            app.set_config_status_text(SharedString::from(err.to_string()));
                        }
                    }
                }
                if let Some(res) = res_auto {
                    match res {
                        Ok(w) => {
                            let mut st = st_c.lock().unwrap();
                            st.saved_autostart = w.autostart.clone();
                            if preserve_unrelated_drafts {
                                for (k, v) in &w.autostart {
                                    st.draft_autostart.insert(k.clone(), v.clone());
                                }
                            } else {
                                st.draft_autostart = w.autostart;
                            }
                            st.autostart_dirty = st.draft_autostart != st.saved_autostart;
                            let sync_note = if w.desktop_synced {
                                "desktop synced".to_owned()
                            } else {
                                w.sync_skipped_reason
                                    .unwrap_or_else(|| "sync skipped".to_owned())
                            };
                            app.set_autostart_status_ok(true);
                            app.set_autostart_status_text(SharedString::from(format!(
                                "Saved /etc/vpnd/autostart.json ({sync_note})."
                            )));
                        }
                        Err(err) => {
                            app.set_autostart_status_ok(false);
                            app.set_autostart_status_text(SharedString::from(err.to_string()));
                        }
                    }
                }
                let mut st = st_c.lock().unwrap();
                merge_bundle(&mut st, bundle);
                apply_state_to_ui(&app, &st);
            }
        });
    });
}

fn spawn_toggle_config_bool(
    weak: &slint::Weak<AppWindow>,
    st_c: &Arc<Mutex<ControllerState>>,
    admin_c: &VpndAdmin,
    client_c: &VpndClient,
    enabled: bool,
    mutate: fn(&mut vpnd_core::VpndConfig, bool),
) {
    let next_cfg = {
        let mut cfg = st_c.lock().unwrap().saved_config.clone();
        mutate(&mut cfg, enabled);
        cfg.validate_and_normalize()
    };
    match next_cfg {
        Ok(cfg) => spawn_commit_settings(
            weak.clone(),
            Arc::clone(st_c),
            admin_c.clone(),
            client_c.clone(),
            SettingsCommitRequest {
                cfg_to_save: Some(cfg),
                auto_to_save: None,
                app_defaults: Vec::new(),
                preserve_unrelated_drafts: true,
            },
        ),
        Err(err) => {
            if let Some(app) = weak.upgrade() {
                app.set_config_status_ok(false);
                app.set_config_status_text(SharedString::from(err.to_string()));
                let st = st_c.lock().unwrap();
                sync_config_draft_to_ui(&app, &st);
            }
        }
    }
}

fn spawn_save_settings(
    weak: slint::Weak<AppWindow>,
    st_c: Arc<Mutex<ControllerState>>,
    admin_c: VpndAdmin,
    client_c: VpndClient,
    save_cfg: bool,
    save_auto: bool,
) {
    if !save_cfg && !save_auto {
        return;
    }
    let cfg_to_save = if save_cfg {
        let mut st = st_c.lock().unwrap();
        if let Err(err) = validate_terminal_spec(&st.draft_config.terminal) {
            if let Some(app) = weak.upgrade() {
                app.set_config_status_ok(false);
                app.set_config_status_text(SharedString::from(err.to_string()));
            }
            return;
        }
        match st.draft_config.validate_and_normalize() {
            Ok(norm) => {
                st.draft_config = norm.clone();
                Some(norm)
            }
            Err(err) => {
                if let Some(app) = weak.upgrade() {
                    app.set_config_status_ok(false);
                    app.set_config_status_text(SharedString::from(err.to_string()));
                }
                return;
            }
        }
    } else {
        None
    };
    let auto_to_save = if save_auto {
        let st = st_c.lock().unwrap();
        Some((
            st.draft_autostart.clone(),
            st.existing_profile_names.clone(),
        ))
    } else {
        None
    };
    spawn_commit_settings(
        weak,
        st_c,
        admin_c,
        client_c,
        SettingsCommitRequest {
            cfg_to_save,
            auto_to_save,
            app_defaults: Vec::new(),
            preserve_unrelated_drafts: false,
        },
    );
}

fn build_picker_routes(status: &StatusResponse, app_id: &str) -> Vec<PickerRouteItem> {
    let cur_default = status.state.app_defaults.get(app_id).map(String::as_str);
    let mut rows = Vec::with_capacity(status.profiles.len() + 3);
    rows.push(PickerRouteItem {
        key: SharedString::from("global"),
        label: SharedString::from(format!(
            "Use Global VPN Settings ({})",
            status.effective_global
        )),
        subtitle: SharedString::from(""),
        badge: SharedString::from("GLOBAL"),
        is_default: cur_default == Some("global"),
    });
    rows.push(PickerRouteItem {
        key: SharedString::from("direct"),
        label: SharedString::from("Direct Internet"),
        subtitle: SharedString::from("Host, LAN, Docker & Mesh Services"),
        badge: SharedString::from("DIRECT"),
        is_default: cur_default == Some("direct"),
    });
    rows.push(PickerRouteItem {
        key: SharedString::from("offline"),
        label: SharedString::from("No Internet"),
        subtitle: SharedString::from(""),
        badge: SharedString::from("OFFLINE"),
        is_default: cur_default == Some("offline"),
    });
    for prof in &status.profiles {
        rows.push(PickerRouteItem {
            key: SharedString::from(prof.as_str()),
            label: SharedString::from(format!("WireGuard — {prof}.conf")),
            subtitle: SharedString::from(""),
            badge: SharedString::from("VPN"),
            is_default: cur_default == Some(prof.as_str()),
        });
    }
    rows
}

fn run_route_picker(
    opts: &CliOpts,
    backend_label: &str,
    initial_theme: &ValidatedTheme,
    start: Instant,
) -> Result<(), Box<dyn std::error::Error>> {
    let app_id = opts
        .app_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if !opts.measure_startup && app_id.is_none() {
        eprintln!("Error: --pick / vpnd-picker requires --app-id <ID>");
        std::process::exit(2);
    }
    let app_id = app_id.unwrap_or_else(|| "app".to_owned());
    let app_name = opts
        .app_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&app_id)
        .to_owned();

    let picker = RoutePickerWindow::new()?;
    apply_theme_globals(
        picker.global::<Theme>(),
        &initial_theme.config,
        backend_label,
        opts.ssd_mode,
    );
    picker.set_app_id(SharedString::from(app_id.as_str()));
    picker.set_app_name(SharedString::from(app_name.as_str()));

    let client = VpndClient::system();
    if !opts.measure_startup {
        match client.status() {
            Ok(st) => {
                picker.set_effective_global(SharedString::from(st.effective_global.as_str()));
                let rows = build_picker_routes(&st, &app_id);
                picker.set_routes(ModelRc::new(VecModel::from(rows)));
            }
            Err(err) => {
                picker.set_error_text(SharedString::from(err.to_string()));
                picker.set_routes(ModelRc::new(VecModel::from(vec![
                    PickerRouteItem {
                        key: SharedString::from("global"),
                        label: SharedString::from("Use Global VPN Settings"),
                        subtitle: SharedString::from(""),
                        badge: SharedString::from("GLOBAL"),
                        is_default: false,
                    },
                    PickerRouteItem {
                        key: SharedString::from("direct"),
                        label: SharedString::from("Direct Internet"),
                        subtitle: SharedString::from("Host, LAN, Docker & Mesh Services"),
                        badge: SharedString::from("DIRECT"),
                        is_default: false,
                    },
                    PickerRouteItem {
                        key: SharedString::from("offline"),
                        label: SharedString::from("No Internet"),
                        subtitle: SharedString::from(""),
                        badge: SharedString::from("OFFLINE"),
                        is_default: false,
                    },
                ])));
            }
        }
    }

    let chosen_route: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    {
        let weak = picker.as_weak();
        let chosen = Rc::clone(&chosen_route);
        picker.on_route_selected(move |route| {
            let r = route.to_string();
            *chosen.borrow_mut() = Some(r);
            if let Some(win) = weak.upgrade() {
                let _ = win.hide();
            }
        });
    }
    {
        let weak = picker.as_weak();
        let chosen = Rc::clone(&chosen_route);
        picker.on_cancelled(move || {
            *chosen.borrow_mut() = None;
            if let Some(win) = weak.upgrade() {
                let _ = win.hide();
            }
        });
    }
    {
        let weak = picker.as_weak();
        let client_c = client.clone();
        let aid = app_id.clone();
        picker.on_toggle_default(move |route_key, enable| {
            let rk = route_key.to_string();
            let target = if enable { Some(rk.as_str()) } else { None };
            if let Some(win) = weak.upgrade() {
                win.set_busy(true);
                match client_c.set_app_default(&aid, target) {
                    Ok(next_state) => {
                        win.set_error_text(SharedString::from(""));
                        let saved = next_state.app_defaults.get(&aid).map(String::as_str);
                        let cur_model = win.get_routes();
                        let updated: Vec<PickerRouteItem> = cur_model
                            .iter()
                            .map(|mut item| {
                                item.is_default = saved == Some(item.key.as_str());
                                item
                            })
                            .collect();
                        win.set_routes(ModelRc::new(VecModel::from(updated)));
                    }
                    Err(err) => {
                        win.set_error_text(SharedString::from(err.to_string()));
                    }
                }
                win.set_busy(false);
            }
        });
    }

    if opts.measure_startup {
        let weak = picker.as_weak();
        let backend_owned = backend_label.to_owned();
        let timer = slint::Timer::default();
        timer.start(
            slint::TimerMode::SingleShot,
            Duration::from_millis(16),
            move || {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                println!("vpnd-picker ({backend_owned}) startup_ms={ms:.2}");
                if let Some(win) = weak.upgrade() {
                    let _ = win.hide();
                }
            },
        );
        picker.run()?;
        return Ok(());
    }

    picker.run()?;
    if let Some(route) = chosen_route.borrow().as_ref() {
        println!("{route}");
        let _ = std::io::stdout().flush();
        return Ok(());
    }
    std::process::exit(1);
}

fn sync_panel_state(panel: &PanelWindow, client: &VpndClient) {
    let master = read_master_snapshot();
    panel.set_master_state_raw(SharedString::from(master.raw_state.as_str()));
    panel.set_master_state_label(SharedString::from(master.kind.label()));

    match client.status() {
        Ok(st) => {
            panel.set_daemon_online(true);
            panel.set_firewall_ok(st.firewall_ok);
            panel.set_global_enabled(st.state.global_enabled);
            panel.set_global_route(SharedString::from(st.state.global_route.as_str()));
            panel.set_follow_global(st.state.follow_global);
            panel.set_always_open_picker(st.state.always_open_picker);

            let fw_tag = if st.firewall_ok { "FW OK" } else { "FW ERROR" };
            let dcg_tag = if st.direct_cgroups_ok {
                "Direct OK".to_owned()
            } else {
                format!("Direct DEGRADED ({})", st.missing_direct_cgroups.len())
            };
            panel.set_status_summary(SharedString::from(if !st.firewall_ok {
                format!(
                    "Firewall Error: {}",
                    st.firewall_error.as_deref().unwrap_or("Integrity failed")
                )
            } else {
                format!(
                    "● Active · Global: {} ({fw_tag} · {dcg_tag})",
                    st.effective_global
                )
            }));

            let mut route_opts = Vec::with_capacity(st.profiles.len() + 2);
            for p in &st.profiles {
                route_opts.push(RouteOptionItem {
                    key: SharedString::from(p.as_str()),
                    label: SharedString::from(format!("{p}.conf")),
                });
            }
            route_opts.push(RouteOptionItem {
                key: SharedString::from("direct"),
                label: SharedString::from("Direct Internet"),
            });
            route_opts.push(RouteOptionItem {
                key: SharedString::from("offline"),
                label: SharedString::from("No Internet"),
            });
            update_model_in_place(panel.get_route_options(), route_opts, route_opt_eq, |m| {
                panel.set_route_options(m)
            });

            let mut lines = Vec::new();
            if let Ok(det) = client.details()
                && let Some(body) = det.details
            {
                for (name, stats) in body.tunnels {
                    let age = stats
                        .handshake_age_s
                        .map(|s| format!("{s}s ago"))
                        .unwrap_or_else(|| "no handshake".to_owned());
                    lines.push(format!(
                        "{name}: {age} | ↓{} ↑{}",
                        fmt_bytes(stats.rx_bytes),
                        fmt_bytes(stats.tx_bytes)
                    ));
                }
            }
            if st.active_units.is_empty() {
                lines.push("Apps: none active".to_owned());
            } else {
                let mut apps: Vec<String> = st
                    .active_units
                    .values()
                    .take(6)
                    .map(|m| format!("{}→{}", m.app_id, m.route))
                    .collect();
                apps.sort();
                lines.push(format!(
                    "Apps ({}): {}",
                    st.active_units.len(),
                    apps.join(", ")
                ));
            }
            panel.set_details_summary(SharedString::from(lines.join("\n")));
        }
        Err(err) => {
            panel.set_daemon_online(false);
            panel.set_firewall_ok(false);
            if master.kind == MasterStateKind::OffBypass {
                panel.set_status_summary(SharedString::from(
                    "○ Master OFF — Bypass for New Launches (No Firewall)",
                ));
                panel.set_details_summary(SharedString::from(
                    "Firewall stopped. New launches use the host network; already-running routed apps keep their namespace until restarted.",
                ));
            } else if master.kind == MasterStateKind::NotActivated {
                panel.set_status_summary(SharedString::from(
                    "○ Not Activated — Open vpnd Manager to Activate",
                ));
                panel.set_details_summary(SharedString::from(
                    "Click Activate System in vpnd Manager or run `sudo vpn-setup activate`.",
                ));
            } else {
                panel.set_status_summary(SharedString::from(format!(
                    "⚠ Daemon Offline (Fail-Closed): {err}"
                )));
                panel.set_details_summary(SharedString::from(
                    "Toggle Master ON to restore, or check vpnd.service.",
                ));
            }
        }
    }
}

fn run_compact_panel(
    opts: &CliOpts,
    backend_label: &str,
    initial_theme: &ValidatedTheme,
    start: Instant,
) -> Result<(), Box<dyn std::error::Error>> {
    let panel = PanelWindow::new()?;
    apply_theme_globals(
        panel.global::<Theme>(),
        &initial_theme.config,
        backend_label,
        opts.ssd_mode,
    );

    let client = VpndClient::system();
    let admin = VpndAdmin::default();
    if !opts.measure_startup {
        sync_panel_state(&panel, &client);
    }

    {
        let weak = panel.as_weak();
        panel.on_close_panel(move || {
            if let Some(win) = weak.upgrade() {
                let _ = win.hide();
            }
        });
    }
    {
        let weak = panel.as_weak();
        let client_c = client.clone();
        panel.on_refresh_now(move || {
            if let Some(win) = weak.upgrade() {
                sync_panel_state(&win, &client_c);
            }
        });
    }
    {
        let weak = panel.as_weak();
        let client_c = client.clone();
        let admin_c = admin.clone();
        panel.on_toggle_master(move |enable| {
            if let Some(win) = weak.upgrade() {
                win.set_master_busy(true);
                win.set_notice_ok(true);
                win.set_notice_text(SharedString::from(if enable {
                    "Starting VPN System & verifying firewall…"
                } else {
                    "Stopping VPN System (entering bypass)…"
                }));
            }
            let weak_c = weak.clone();
            let client_in = client_c.clone();
            let admin_in = admin_c.clone();
            std::thread::spawn(move || {
                let res = admin_in.set_master(enable);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = weak_c.upgrade() {
                        win.set_master_busy(false);
                        match res {
                            Ok(m) => {
                                win.set_notice_ok(!m.partial_nic_restore);
                                win.set_notice_text(SharedString::from(m.message));
                            }
                            Err(err) => {
                                win.set_notice_ok(false);
                                win.set_notice_text(SharedString::from(err.to_string()));
                            }
                        }
                        sync_panel_state(&win, &client_in);
                    }
                });
            });
        });
    }
    {
        let weak = panel.as_weak();
        let client_c = client.clone();
        panel.on_set_global_enabled(move |en| {
            let _ = client_c.set_global_enabled(en);
            if let Some(win) = weak.upgrade() {
                sync_panel_state(&win, &client_c);
            }
        });
    }
    {
        let weak = panel.as_weak();
        let client_c = client.clone();
        panel.on_select_global_route(move |r| {
            let _ = client_c.set_global_route(r.as_str());
            if let Some(win) = weak.upgrade() {
                sync_panel_state(&win, &client_c);
            }
        });
    }
    {
        let weak = panel.as_weak();
        let client_c = client.clone();
        panel.on_set_follow_global(move |en| {
            let _ = client_c.set_follow_global(en);
            if let Some(win) = weak.upgrade() {
                sync_panel_state(&win, &client_c);
            }
        });
    }
    {
        let weak = panel.as_weak();
        let client_c = client.clone();
        panel.on_set_always_open_picker(move |en| {
            let _ = client_c.set_always_open_picker(en);
            if let Some(win) = weak.upgrade() {
                sync_panel_state(&win, &client_c);
            }
        });
    }
    {
        let weak = panel.as_weak();
        let client_c = client.clone();
        panel.on_reload_configs(move || {
            let weak_c = weak.clone();
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = client_in.reload();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = weak_c.upgrade() {
                        match res {
                            Ok(r) => {
                                win.set_notice_ok(r.errors.is_empty());
                                win.set_notice_text(SharedString::from(format!(
                                    "Reloaded {} profile(s).",
                                    r.profiles.len()
                                )));
                            }
                            Err(err) => {
                                win.set_notice_ok(false);
                                win.set_notice_text(SharedString::from(err.to_string()));
                            }
                        }
                        sync_panel_state(&win, &client_in);
                    }
                });
            });
        });
    }
    {
        let weak = panel.as_weak();
        panel.on_open_full_manager(move || {
            let exe = resolve_system_bin("vpnd-manager");
            let _ = Command::new(exe)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            if let Some(win) = weak.upgrade() {
                let _ = win.hide();
            }
        });
    }

    if opts.measure_startup {
        let weak = panel.as_weak();
        let backend_owned = backend_label.to_owned();
        let timer = slint::Timer::default();
        timer.start(
            slint::TimerMode::SingleShot,
            Duration::from_millis(16),
            move || {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                println!("vpnd-panel ({backend_owned}) startup_ms={ms:.2}");
                if let Some(win) = weak.upgrade() {
                    let _ = win.hide();
                }
            },
        );
        panel.run()?;
        return Ok(());
    }

    let refresh_timer = slint::Timer::default();
    {
        let weak = panel.as_weak();
        let client_c = client.clone();
        refresh_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_secs(4),
            move || {
                if let Some(win) = weak.upgrade() {
                    sync_panel_state(&win, &client_c);
                }
            },
        );
    }

    panel.run()?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let opts = parse_cli_invocation(std::env::args());
    if opts.show_help {
        print_help();
        return Ok(());
    }
    if opts.show_version {
        println!("vpnd-manager {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let backend_label = select_renderer(opts.renderer.as_deref());
    let (initial_theme, theme_ok, theme_msg) = load_startup_theme(opts.theme_path.as_deref())?;

    if opts.pick_mode {
        return run_route_picker(&opts, &backend_label, &initial_theme, start);
    }
    if opts.panel_mode {
        return run_compact_panel(&opts, &backend_label, &initial_theme, start);
    }

    let ui = AppWindow::new()?;
    ui.global::<Theme>().set_ssd_mode(opts.ssd_mode);
    if let Some((w, h)) = opts.initial_size {
        ui.window()
            .set_size(slint::LogicalSize::new(w as f32, h as f32));
    }
    if let Some(tab_idx) = opts.initial_tab {
        ui.set_active_tab(tab_idx);
    }
    ui.set_theme_status_ok(theme_ok);
    ui.set_theme_status_text(SharedString::from(theme_msg));

    let current_theme = Arc::new(Mutex::new(initial_theme.config.clone()));
    apply_theme_to_ui(
        &ui,
        &initial_theme.config,
        &initial_theme.warnings,
        &backend_label,
    );

    let client = VpndClient::system();
    let admin = VpndAdmin::default();
    let st_arc = Arc::new(Mutex::new(ControllerState {
        diag_log_limit: 100,
        ..ControllerState::default()
    }));

    // Initial synchronous bundle fetch (or background if measure_startup? fast Unix socket is <5ms)
    if !opts.measure_startup {
        let initial_bundle = fetch_all_bundle(&client, 100, true);
        {
            let mut st = st_arc.lock().unwrap();
            merge_bundle(&mut st, initial_bundle);
            apply_state_to_ui(&ui, &st);
        }
    }

    if let Some(ref import_path) = opts.import_path {
        load_and_preview_conf(&ui, &st_arc, &admin, import_path, "CLI --import");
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

    // Global Refresh & Tab Switch Refresh
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let client_c = client.clone();
        ui.on_refresh_all(move || {
            if let Some(app) = weak.upgrade() {
                spawn_refresh(&app, &st_c, &client_c, true);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let client_c = client.clone();
        ui.on_tab_changed(move |tab| {
            if let Some(app) = weak.upgrade() {
                let need_heavy = matches!(tab, 0 | 3 | 4 | 5 | 6);
                spawn_refresh(&app, &st_c, &client_c, need_heavy);
            }
        });
    }

    // Overview: Master ON/OFF via pkexec vpn-master
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_toggle_master(move |enable| {
            if let Some(app) = weak.upgrade() {
                app.set_master_busy(true);
                app.set_master_feedback(SharedString::from(if enable {
                    "Starting VPN System & verifying firewall…"
                } else {
                    "Stopping VPN System (entering bypass)…"
                }));
                app.set_master_feedback_ok(true);
            }
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let admin_in = admin_c.clone();
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = admin_in.set_master(enable);
                let bundle = fetch_all_bundle(&client_in, 100, true);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        app.set_master_busy(false);
                        match res {
                            Ok(mres) => {
                                app.set_master_feedback_ok(!mres.partial_nic_restore);
                                app.set_master_feedback(SharedString::from(mres.message));
                            }
                            Err(err) => {
                                app.set_master_feedback_ok(false);
                                app.set_master_feedback(SharedString::from(err.to_string()));
                            }
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        });
    }

    // Overview / Settings: 1-click System Activation & Deactivation via pkexec vpn-setup
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_activate_system(move || {
            let allow_no_profiles = st_c.lock().unwrap().existing_profile_names.is_empty();
            if let Some(app) = weak.upgrade() {
                app.set_setup_busy(true);
                app.set_setup_feedback_ok(true);
                app.set_setup_feedback(SharedString::from(
                    "Activating host firewall & systemd integration via pkexec vpn-setup…",
                ));
            }
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let admin_in = admin_c.clone();
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = admin_in.activate_system(allow_no_profiles);
                let bundle = fetch_all_bundle(&client_in, 100, true);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        app.set_setup_busy(false);
                        match res {
                            Ok(sres) => {
                                app.set_setup_feedback_ok(true);
                                app.set_setup_feedback(SharedString::from(sres.message));
                            }
                            Err(err) => {
                                app.set_setup_feedback_ok(false);
                                app.set_setup_feedback(SharedString::from(err.to_string()));
                            }
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_confirm_deactivate_system(move || {
            if let Some(app) = weak.upgrade() {
                app.set_setup_busy(true);
                app.set_setup_feedback_ok(true);
                app.set_setup_feedback(SharedString::from(
                    "Deactivating vpnd firewall & restoring host state via pkexec vpn-setup…",
                ));
            }
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let admin_in = admin_c.clone();
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = admin_in.deactivate_system(true);
                let bundle = fetch_all_bundle(&client_in, 100, true);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        app.set_setup_busy(false);
                        match res {
                            Ok(sres) => {
                                app.set_setup_feedback_ok(true);
                                app.set_setup_feedback(SharedString::from(sres.message));
                            }
                            Err(err) => {
                                app.set_setup_feedback_ok(false);
                                app.set_setup_feedback(SharedString::from(err.to_string()));
                            }
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        });
    }

    // Open Direct Shell via $TERMINAL -> kitty -> alacritty -> foot -> wezterm -> ghostty -> konsole -> gnome-terminal -> xterm
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        ui.on_open_direct_shell(move || {
            let term_cfg = st_c.lock().unwrap().draft_config.terminal.clone();
            let res = admin_c.launch_direct_shell(&term_cfg);
            if let Some(app) = weak.upgrade() {
                match res {
                    Ok(term_label) => {
                        let msg = format!(
                            "Opened Direct Shell ({term_label}) via vpn-run --route direct."
                        );
                        app.set_overview_notice_ok(true);
                        app.set_overview_notice(SharedString::from(msg.as_str()));
                        app.set_services_status_ok(true);
                        app.set_services_status_text(SharedString::from(msg.as_str()));
                        app.set_apps_status_ok(true);
                        app.set_apps_status_text(SharedString::from(msg));
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        app.set_overview_notice_ok(false);
                        app.set_overview_notice(SharedString::from(msg.as_str()));
                        app.set_services_status_ok(false);
                        app.set_services_status_text(SharedString::from(msg.as_str()));
                        app.set_apps_status_ok(false);
                        app.set_apps_status_text(SharedString::from(msg));
                    }
                }
            }
        });
    }

    // 1-click IP copy feedback + CLI fallback
    {
        let weak = ui.as_weak();
        ui.on_copy_text(move |raw_txt| {
            let txt = raw_txt.to_string();
            let weak_bg = weak.clone();
            if let Some(app) = weak.upgrade() {
                app.set_copied_label(SharedString::from(format!("Copied: {txt}")));
            }
            std::thread::spawn(move || {
                let _ = copy_text_cli_fallback(&txt);
                std::thread::sleep(Duration::from_millis(2400));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_bg.upgrade()
                        && app.get_copied_label().as_str() == format!("Copied: {txt}")
                    {
                        app.set_copied_label(SharedString::from(""));
                    }
                });
            });
        });
    }

    // Runtime RPC mutations (vpnd.sock)
    type RpcMutationOp = Box<dyn FnOnce(&VpndClient) -> Result<(), String> + Send>;
    let run_rpc_mutation = {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let client_c = client.clone();
        move |op: RpcMutationOp| {
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let err_opt = op(&client_in).err();
                let bundle = fetch_all_bundle(&client_in, 100, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        if let Some(err) = err_opt {
                            app.set_overview_notice_ok(false);
                            app.set_overview_notice(SharedString::from(err));
                        } else {
                            app.set_overview_notice_ok(true);
                            app.set_overview_notice(SharedString::from(""));
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        }
    };

    {
        let mut_fn = run_rpc_mutation.clone();
        ui.on_set_global_enabled(move |en| {
            mut_fn(Box::new(move |c| {
                c.set_global_enabled(en)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }));
        });
    }
    {
        let weak_c = ui.as_weak();
        let mut_fn = run_rpc_mutation.clone();
        ui.on_select_global_route(move |route| {
            if let Some(app) = weak_c.upgrade() {
                app.set_global_route(route.clone());
            }
            let r = route.to_string();
            mut_fn(Box::new(move |c| {
                c.set_global_route(&r)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }));
        });
    }
    {
        let mut_fn = run_rpc_mutation.clone();
        ui.on_set_follow_global(move |en| {
            mut_fn(Box::new(move |c| {
                c.set_follow_global(en)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }));
        });
    }
    {
        let mut_fn = run_rpc_mutation.clone();
        ui.on_set_always_open_picker(move |en| {
            mut_fn(Box::new(move |c| {
                c.set_always_open_picker(en)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }));
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let client_c = client.clone();
        ui.on_reload_daemon_configs(move || {
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = client_in.reload();
                let bundle = fetch_all_bundle(&client_in, 100, true);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        match res {
                            Ok(r) => {
                                let msg = if r.errors.is_empty() && r.reconcile_issues.is_empty() {
                                    format!("Reloaded {} profile(s) cleanly.", r.profiles.len())
                                } else {
                                    format!(
                                        "Reloaded with issues: {} {}",
                                        r.errors.join("; "),
                                        r.reconcile_issues.join("; ")
                                    )
                                };
                                app.set_overview_notice_ok(r.errors.is_empty());
                                app.set_overview_notice(SharedString::from(msg));
                            }
                            Err(err) => {
                                app.set_overview_notice_ok(false);
                                app.set_overview_notice(SharedString::from(err.to_string()));
                            }
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        });
    }

    // Applications callbacks
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let client_c = client.clone();
        ui.on_set_app_default(move |raw_app_id, raw_route| {
            let app_id = raw_app_id.trim().to_owned();
            if app_id.is_empty() {
                return;
            }
            if let Err(err) = validate_app_id(&app_id) {
                if let Some(app) = weak.upgrade() {
                    app.set_apps_status_ok(false);
                    app.set_apps_status_text(SharedString::from(err.to_string()));
                }
                return;
            }
            let route_opt = if raw_route.trim().is_empty() {
                None
            } else {
                Some(raw_route.trim().to_owned())
            };
            if let Some(app) = weak.upgrade()
                && let Some(vec_model) = app
                    .get_desktop_apps()
                    .as_any()
                    .downcast_ref::<VecModel<DesktopAppItem>>()
            {
                for idx in 0..vec_model.row_count() {
                    if let Some(mut item) = vec_model.row_data(idx)
                        && item.app_id.as_str() == app_id
                    {
                        item.saved_default = SharedString::from(route_opt.as_deref().unwrap_or(""));
                        vec_model.set_row_data(idx, item);
                        break;
                    }
                }
            }
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = client_in.set_app_default(&app_id, route_opt.as_deref());
                let bundle = fetch_all_bundle(&client_in, 100, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        match res {
                            Ok(_) => {
                                app.set_apps_status_ok(true);
                                app.set_apps_status_text(SharedString::from(match route_opt {
                                    Some(ref r) => {
                                        format!("Saved default route '{r}' for '{app_id}'.")
                                    }
                                    None => format!("Cleared saved default route for '{app_id}'."),
                                }));
                            }
                            Err(err) => {
                                app.set_apps_status_ok(false);
                                app.set_apps_status_text(SharedString::from(err.to_string()));
                            }
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_resync_wrappers(move || {
            if let Some(app) = weak.upgrade() {
                app.set_resync_busy(true);
                app.set_apps_status_ok(true);
                app.set_apps_status_text(SharedString::from(
                    "Resyncing desktop wrappers via pkexec vpn-admin…",
                ));
            }
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let admin_in = admin_c.clone();
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = admin_in.resync_desktop();
                let bundle = fetch_all_bundle(&client_in, 100, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        app.set_resync_busy(false);
                        match res {
                            Ok(_) => {
                                app.set_apps_status_ok(true);
                                app.set_apps_status_text(SharedString::from(
                                    "Desktop and autostart wrappers resynchronized.",
                                ));
                            }
                            Err(err) => {
                                app.set_apps_status_ok(false);
                                app.set_apps_status_text(SharedString::from(err.to_string()));
                            }
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_apps_search_changed(move |query| {
            let mut st = st_c.lock().unwrap();
            st.apps_search = query.to_string();
            if let Some(app) = weak.upgrade() {
                sync_apps_list_to_ui(&app, &st);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_apps_filter_changed(move |mode| {
            let mut st = st_c.lock().unwrap();
            st.apps_filter = mode;
            if let Some(app) = weak.upgrade() {
                app.set_apps_filter_mode(mode);
                sync_apps_list_to_ui(&app, &st);
            }
        });
    }

    // Profiles callbacks
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_import_name_edited(move |txt| {
            let existing = st_c.lock().unwrap().existing_profile_names.clone();
            let collision = check_profile_collision(txt.as_str(), &existing);
            if let Some(app) = weak.upgrade() {
                app.set_import_name_collision(collision);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_clear_preview(move || {
            st_c.lock().unwrap().preview_file_path = None;
            if let Some(app) = weak.upgrade() {
                app.set_preview_loaded(false);
                app.set_preview_error(SharedString::from(""));
                app.set_preview_file_path(SharedString::from(""));
                app.set_import_name_input(SharedString::from(""));
                app.set_import_overwrite(false);
                app.set_import_name_collision(false);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_install_previewed_profile(move |raw_name, overwrite| {
            let name = raw_name.trim().to_owned();
            if let Err(err) = validate_profile_name(&name) {
                if let Some(app) = weak.upgrade() {
                    app.set_profile_action_ok(false);
                    app.set_profile_action_status(SharedString::from(err.to_string()));
                }
                return;
            }
            let path_opt = st_c.lock().unwrap().preview_file_path.clone();
            let Some(file_path) = path_opt else {
                if let Some(app) = weak.upgrade() {
                    app.set_profile_action_ok(false);
                    app.set_profile_action_status(SharedString::from(
                        "No previewed .conf file path available.",
                    ));
                }
                return;
            };
            if let Some(app) = weak.upgrade() {
                app.set_admin_busy(true);
                app.set_profile_action_ok(true);
                app.set_profile_action_status(SharedString::from(format!(
                    "Installing '{name}.conf' via pkexec vpn-admin…"
                )));
            }
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let admin_in = admin_c.clone();
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = admin_in.import_profile_file(&name, &file_path, overwrite);
                let bundle = fetch_all_bundle(&client_in, 100, true);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        app.set_admin_busy(false);
                        match res {
                            Ok(imp) => {
                                app.set_profile_action_ok(true);
                                app.set_profile_action_status(SharedString::from(format!(
                                    "Installed '{name}.conf' (0600 root:root{}, daemon_reloaded={}).",
                                    if imp.overwritten { ", overwritten" } else { "" },
                                    imp.reloaded
                                )));
                                app.set_preview_loaded(false);
                                app.set_preview_file_path(SharedString::from(""));
                                app.set_import_name_input(SharedString::from(""));
                                app.set_import_overwrite(false);
                                st_in.lock().unwrap().preview_file_path = None;
                            }
                            Err(err) => {
                                app.set_profile_action_ok(false);
                                app.set_profile_action_status(SharedString::from(err.to_string()));
                            }
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_confirm_remove_profile(move |raw_name| {
            let name = raw_name.trim().to_owned();
            if let Some(app) = weak.upgrade() {
                app.set_admin_busy(true);
                app.set_profile_action_ok(true);
                app.set_profile_action_status(SharedString::from(format!(
                    "Removing '{name}.conf' via pkexec vpn-admin…"
                )));
            }
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let admin_in = admin_c.clone();
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = admin_in.remove_profile(&name);
                let bundle = fetch_all_bundle(&client_in, 100, true);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        app.set_admin_busy(false);
                        match res {
                            Ok(rm) => {
                                let warn_suffix = if rm.warnings.is_empty() {
                                    String::new()
                                } else {
                                    format!(" Warnings: {}", rm.warnings.join("; "))
                                };
                                app.set_profile_action_ok(true);
                                app.set_profile_action_status(SharedString::from(format!(
                                    "Removed '{name}.conf' (daemon_reloaded={}).{warn_suffix}",
                                    rm.reloaded
                                )));
                            }
                            Err(err) => {
                                app.set_profile_action_ok(false);
                                app.set_profile_action_status(SharedString::from(err.to_string()));
                            }
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        });
    }

    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_reresolve_profile(move |raw_name| {
            let name = raw_name.trim().to_owned();
            if let Some(app) = weak.upgrade() {
                app.set_admin_busy(true);
                app.set_profile_action_ok(true);
                app.set_profile_action_status(SharedString::from(format!(
                    "Re-resolving origin hostname endpoint for '{name}.conf' via pkexec vpn-admin…"
                )));
            }
            let weak_c = weak.clone();
            let st_in = Arc::clone(&st_c);
            let admin_in = admin_c.clone();
            let client_in = client_c.clone();
            std::thread::spawn(move || {
                let res = admin_in.reresolve_endpoint(&name);
                let bundle = fetch_all_bundle(&client_in, 100, true);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_c.upgrade() {
                        app.set_admin_busy(false);
                        match res {
                            Ok(rr) => {
                                let eps = rr
                                    .resolutions
                                    .iter()
                                    .map(|r| format!("{} -> {}", r.origin_host, r.endpoint))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                app.set_profile_action_ok(true);
                                app.set_profile_action_status(SharedString::from(format!(
                                    "Re-resolved '{name}.conf' ({}; daemon_reloaded={}).",
                                    if eps.is_empty() { "ok" } else { &eps },
                                    rr.reloaded
                                )));
                            }
                            Err(err) => {
                                app.set_profile_action_ok(false);
                                app.set_profile_action_status(SharedString::from(err.to_string()));
                            }
                        }
                        let mut st = st_in.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        });
    }

    // Structured Settings (config.json) callbacks
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_add_direct_dns(move |raw| {
            if let Some(app) = weak.upgrade() {
                match validate_direct_dns_entry(raw.as_str()) {
                    Ok(norm) => {
                        let mut st = st_c.lock().unwrap();
                        if st.draft_config.direct_dns.len() >= 8 {
                            app.set_config_status_ok(false);
                            app.set_config_status_text(SharedString::from(
                                "Maximum of 8 Direct DNS servers reached.",
                            ));
                            return;
                        }
                        if !st.draft_config.direct_dns.contains(&norm) {
                            st.draft_config.direct_dns.push(norm);
                            st.config_dirty = st.draft_config != st.saved_config;
                        }
                        app.set_config_status_text(SharedString::from(""));
                        sync_config_draft_to_ui(&app, &st);
                    }
                    Err(err) => {
                        app.set_config_status_ok(false);
                        app.set_config_status_text(SharedString::from(err.to_string()));
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_remove_direct_dns(move |ip| {
            if let Some(app) = weak.upgrade() {
                let mut st = st_c.lock().unwrap();
                if st.draft_config.direct_dns.len() <= 1 {
                    app.set_config_status_ok(false);
                    app.set_config_status_text(SharedString::from(
                        "At least one Direct DNS server is required.",
                    ));
                    return;
                }
                st.draft_config.direct_dns.retain(|x| x != ip.as_str());
                st.config_dirty = st.draft_config != st.saved_config;
                app.set_config_status_text(SharedString::from(""));
                sync_config_draft_to_ui(&app, &st);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_set_single_instance_policy(move |pol| {
            if let Some(app) = weak.upgrade() {
                let mut st = st_c.lock().unwrap();
                st.draft_config.single_instance_policy = if pol.as_str() == "allow" {
                    SingleInstancePolicy::Allow
                } else {
                    SingleInstancePolicy::Block
                };
                st.config_dirty = st.draft_config != st.saved_config;
                sync_config_draft_to_ui(&app, &st);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_set_emergency_nic_scope(move |scope| {
            if let Some(app) = weak.upgrade() {
                let mut st = st_c.lock().unwrap();
                st.draft_config.emergency_nic_scope = if scope.as_str() == "physical_only" {
                    EmergencyNicScope::PhysicalOnly
                } else {
                    EmergencyNicScope::AllNonLoopback
                };
                st.config_dirty = st.draft_config != st.saved_config;
                sync_config_draft_to_ui(&app, &st);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_terminal_edited(move |txt| {
            let mut st = st_c.lock().unwrap();
            st.draft_config.terminal = txt.to_string();
            st.config_dirty = st.draft_config != st.saved_config;
            if let Some(app) = weak.upgrade() {
                app.set_config_dirty(st.config_dirty);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_add_multi_instance_app(move |raw| {
            if let Some(app) = weak.upgrade() {
                match validate_multi_instance_app(raw.as_str()) {
                    Ok(clean) => {
                        let mut st = st_c.lock().unwrap();
                        if !st.draft_config.multi_instance_apps.contains(&clean) {
                            st.draft_config.multi_instance_apps.push(clean);
                            st.config_dirty = st.draft_config != st.saved_config;
                        }
                        app.set_config_status_text(SharedString::from(""));
                        sync_config_draft_to_ui(&app, &st);
                    }
                    Err(err) => {
                        app.set_config_status_ok(false);
                        app.set_config_status_text(SharedString::from(err.to_string()));
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_remove_multi_instance_app(move |name| {
            if let Some(app) = weak.upgrade() {
                let mut st = st_c.lock().unwrap();
                st.draft_config
                    .multi_instance_apps
                    .retain(|x| x != name.as_str());
                st.config_dirty = st.draft_config != st.saved_config;
                sync_config_draft_to_ui(&app, &st);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_add_tcp_port(move |raw| {
            if let Some(app) = weak.upgrade() {
                match validate_port_str(raw.as_str()) {
                    Ok(port) => {
                        let mut st = st_c.lock().unwrap();
                        if !st.draft_config.allowed_loopback_tcp_ports.contains(&port) {
                            st.draft_config.allowed_loopback_tcp_ports.push(port);
                            st.draft_config.allowed_loopback_tcp_ports.sort_unstable();
                            st.config_dirty = st.draft_config != st.saved_config;
                        }
                        app.set_config_status_text(SharedString::from(""));
                        sync_config_draft_to_ui(&app, &st);
                    }
                    Err(err) => {
                        app.set_config_status_ok(false);
                        app.set_config_status_text(SharedString::from(err.to_string()));
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_remove_tcp_port(move |raw| {
            if let Ok(port) = raw.as_str().parse::<u16>() {
                let mut st = st_c.lock().unwrap();
                st.draft_config
                    .allowed_loopback_tcp_ports
                    .retain(|&p| p != port);
                st.config_dirty = st.draft_config != st.saved_config;
                if let Some(app) = weak.upgrade() {
                    sync_config_draft_to_ui(&app, &st);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_add_udp_port(move |raw| {
            if let Some(app) = weak.upgrade() {
                match validate_port_str(raw.as_str()) {
                    Ok(port) => {
                        let mut st = st_c.lock().unwrap();
                        if !st.draft_config.allowed_loopback_udp_ports.contains(&port) {
                            st.draft_config.allowed_loopback_udp_ports.push(port);
                            st.draft_config.allowed_loopback_udp_ports.sort_unstable();
                            st.config_dirty = st.draft_config != st.saved_config;
                        }
                        app.set_config_status_text(SharedString::from(""));
                        sync_config_draft_to_ui(&app, &st);
                    }
                    Err(err) => {
                        app.set_config_status_ok(false);
                        app.set_config_status_text(SharedString::from(err.to_string()));
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_remove_udp_port(move |raw| {
            if let Ok(port) = raw.as_str().parse::<u16>() {
                let mut st = st_c.lock().unwrap();
                st.draft_config
                    .allowed_loopback_udp_ports
                    .retain(|&p| p != port);
                st.config_dirty = st.draft_config != st.saved_config;
                if let Some(app) = weak.upgrade() {
                    sync_config_draft_to_ui(&app, &st);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_add_lan_tcp_port(move |raw| {
            if let Some(app) = weak.upgrade() {
                match PortSpec::parse_str(raw.as_str()) {
                    Ok(spec) => {
                        let mut st = st_c.lock().unwrap();
                        if !st.draft_config.lan_inbound_tcp_ports.contains(&spec) {
                            st.draft_config.lan_inbound_tcp_ports.push(spec);
                            if let Ok(norm) = st.draft_config.validate_and_normalize() {
                                st.draft_config = norm;
                            }
                            st.config_dirty = st.draft_config != st.saved_config;
                        }
                        app.set_config_status_text(SharedString::from(""));
                        sync_config_draft_to_ui(&app, &st);
                    }
                    Err(err) => {
                        app.set_config_status_ok(false);
                        app.set_config_status_text(SharedString::from(err.to_string()));
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_remove_lan_tcp_port(move |raw| {
            if let Ok(spec) = PortSpec::parse_str(raw.as_str()) {
                let mut st = st_c.lock().unwrap();
                st.draft_config.lan_inbound_tcp_ports.retain(|&p| p != spec);
                st.config_dirty = st.draft_config != st.saved_config;
                if let Some(app) = weak.upgrade() {
                    sync_config_draft_to_ui(&app, &st);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_add_lan_udp_port(move |raw| {
            if let Some(app) = weak.upgrade() {
                match PortSpec::parse_str(raw.as_str()) {
                    Ok(spec) => {
                        let mut st = st_c.lock().unwrap();
                        if !st.draft_config.lan_inbound_udp_ports.contains(&spec) {
                            st.draft_config.lan_inbound_udp_ports.push(spec);
                            if let Ok(norm) = st.draft_config.validate_and_normalize() {
                                st.draft_config = norm;
                            }
                            st.config_dirty = st.draft_config != st.saved_config;
                        }
                        app.set_config_status_text(SharedString::from(""));
                        sync_config_draft_to_ui(&app, &st);
                    }
                    Err(err) => {
                        app.set_config_status_ok(false);
                        app.set_config_status_text(SharedString::from(err.to_string()));
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_remove_lan_udp_port(move |raw| {
            if let Ok(spec) = PortSpec::parse_str(raw.as_str()) {
                let mut st = st_c.lock().unwrap();
                st.draft_config.lan_inbound_udp_ports.retain(|&p| p != spec);
                st.config_dirty = st.draft_config != st.saved_config;
                if let Some(app) = weak.upgrade() {
                    sync_config_draft_to_ui(&app, &st);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_discard_config(move || {
            if let Some(app) = weak.upgrade() {
                let mut st = st_c.lock().unwrap();
                st.draft_config = st.saved_config.clone();
                st.config_dirty = false;
                app.set_config_status_ok(true);
                app.set_config_status_text(SharedString::from("Discarded unsaved config changes."));
                sync_config_draft_to_ui(&app, &st);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_set_auto_allow_container_lan(move |enabled| {
            spawn_toggle_config_bool(&weak, &st_c, &admin_c, &client_c, enabled, |cfg, val| {
                cfg.auto_allow_container_lan_ports = val
            });
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_set_auto_allow_external_services(move |enabled| {
            spawn_toggle_config_bool(&weak, &st_c, &admin_c, &client_c, enabled, |cfg, val| {
                cfg.auto_allow_external_services = val
            });
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_set_notify_blocked_services(move |enabled| {
            spawn_toggle_config_bool(&weak, &st_c, &admin_c, &client_c, enabled, |cfg, val| {
                cfg.notify_blocked_services = val
            });
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_toggle_detected_lan_port(move |proto, port, is_kdeconnect, currently_allowed| {
            let Ok(port_u16) = u16::try_from(port) else {
                return;
            };
            let (plan, profiles) = {
                let st = st_c.lock().unwrap();
                (
                    compute_toggled_lan_port_update(
                        &st.saved_config,
                        &st.saved_autostart,
                        proto.as_str(),
                        port_u16,
                        is_kdeconnect,
                        currently_allowed,
                    ),
                    st.existing_profile_names.clone(),
                )
            };
            match plan {
                Ok(toggle_plan) => spawn_commit_settings(
                    weak.clone(),
                    Arc::clone(&st_c),
                    admin_c.clone(),
                    client_c.clone(),
                    SettingsCommitRequest {
                        cfg_to_save: Some(toggle_plan.config),
                        auto_to_save: toggle_plan.autostart.map(|a| (a, profiles)),
                        app_defaults: toggle_plan.app_defaults,
                        preserve_unrelated_drafts: true,
                    },
                ),
                Err(err) => {
                    if let Some(app) = weak.upgrade() {
                        app.set_config_status_ok(false);
                        app.set_config_status_text(SharedString::from(err));
                    }
                }
            }
        });
    }

    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_save_config(move || {
            spawn_save_settings(
                weak.clone(),
                Arc::clone(&st_c),
                admin_c.clone(),
                client_c.clone(),
                true,
                false,
            );
        });
    }

    // Autostart callbacks
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_add_or_update_autostart(move |raw_id, raw_route| {
            if let Some(app) = weak.upgrade() {
                match validate_app_id(raw_id.as_str()) {
                    Ok(app_id) => {
                        let mut st = st_c.lock().unwrap();
                        st.draft_autostart
                            .insert(app_id, raw_route.trim().to_owned());
                        st.autostart_dirty = st.draft_autostart != st.saved_autostart;
                        app.set_autostart_status_text(SharedString::from(""));
                        sync_autostart_draft_to_ui(&app, &st);
                    }
                    Err(err) => {
                        app.set_autostart_status_ok(false);
                        app.set_autostart_status_text(SharedString::from(err.to_string()));
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_remove_autostart(move |app_id| {
            if let Some(app) = weak.upgrade() {
                let mut st = st_c.lock().unwrap();
                st.draft_autostart.remove(app_id.as_str());
                st.autostart_dirty = st.draft_autostart != st.saved_autostart;
                sync_autostart_draft_to_ui(&app, &st);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_discard_autostart(move || {
            if let Some(app) = weak.upgrade() {
                let mut st = st_c.lock().unwrap();
                st.draft_autostart = st.saved_autostart.clone();
                st.autostart_dirty = false;
                app.set_autostart_status_ok(true);
                app.set_autostart_status_text(SharedString::from(
                    "Discarded unsaved autostart changes.",
                ));
                sync_autostart_draft_to_ui(&app, &st);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_save_autostart(move || {
            spawn_save_settings(
                weak.clone(),
                Arc::clone(&st_c),
                admin_c.clone(),
                client_c.clone(),
                false,
                true,
            );
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_save_all_dirty(move || {
            let (dirty_cfg, dirty_auto) = {
                let st = st_c.lock().unwrap();
                (st.config_dirty, st.autostart_dirty)
            };
            spawn_save_settings(
                weak.clone(),
                Arc::clone(&st_c),
                admin_c.clone(),
                client_c.clone(),
                dirty_cfg,
                dirty_auto,
            );
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_discard_all_dirty(move || {
            if let Some(app) = weak.upgrade() {
                let mut st = st_c.lock().unwrap();
                if st.config_dirty {
                    st.draft_config = st.saved_config.clone();
                    st.config_dirty = false;
                    app.set_config_status_ok(true);
                    app.set_config_status_text(SharedString::from(
                        "Discarded unsaved config changes.",
                    ));
                }
                if st.autostart_dirty {
                    st.draft_autostart = st.saved_autostart.clone();
                    st.autostart_dirty = false;
                    app.set_autostart_status_ok(true);
                    app.set_autostart_status_text(SharedString::from(
                        "Discarded unsaved autostart changes.",
                    ));
                }
                sync_config_draft_to_ui(&app, &st);
                sync_autostart_draft_to_ui(&app, &st);
            }
        });
    }

    // Diagnostics callbacks
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let client_c = client.clone();
        ui.on_refresh_diagnostics(move |limit| {
            let clamped = limit.clamp(0, 200) as u16;
            st_c.lock().unwrap().diag_log_limit = clamped;
            if let Some(app) = weak.upgrade() {
                spawn_refresh(&app, &st_c, &client_c, true);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_diag_log_filter_changed(move |txt| {
            let mut st = st_c.lock().unwrap();
            st.diag_log_filter = txt.to_string();
            if let Some(app) = weak.upgrade() {
                sync_logs_to_ui(&app, &st);
            }
        });
    }

    // Services callbacks (Phase 5)
    let run_service_admin_op =
        |weak: slint::Weak<AppWindow>,
         st_c: Arc<Mutex<ControllerState>>,
         client_c: VpndClient,
         pending_msg: String,
         op: Box<dyn FnOnce() -> Result<String, String> + Send>| {
            if let Some(app) = weak.upgrade() {
                app.set_admin_busy(true);
                app.set_services_status_ok(true);
                app.set_services_status_text(SharedString::from(pending_msg));
            }
            std::thread::spawn(move || {
                let res = op();
                let bundle = fetch_all_bundle(&client_c, 100, true);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        app.set_admin_busy(false);
                        match res {
                            Ok(msg) => {
                                app.set_services_status_ok(true);
                                app.set_services_status_text(SharedString::from(msg));
                            }
                            Err(err) => {
                                app.set_services_status_ok(false);
                                app.set_services_status_text(SharedString::from(err));
                            }
                        }
                        let mut st = st_c.lock().unwrap();
                        merge_bundle(&mut st, bundle);
                        apply_state_to_ui(&app, &st);
                    }
                });
            });
        };

    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_set_service_policy(move |raw_unit, raw_policy, restart| {
            let (valid_unit, policy) =
                match validate_service_policy(raw_unit.as_str(), raw_policy.as_str()) {
                    Ok(pair) => pair,
                    Err(err) => {
                        if let Some(app) = weak.upgrade() {
                            app.set_services_status_ok(false);
                            app.set_services_status_text(SharedString::from(err.to_string()));
                        }
                        return;
                    }
                };
            let admin_in = admin_c.clone();
            let u_msg = valid_unit.clone();
            let p_msg = policy.clone();
            run_service_admin_op(
                weak.clone(),
                Arc::clone(&st_c),
                client_c.clone(),
                format!("Applying '{policy}' to {valid_unit} via pkexec vpn-admin…"),
                Box::new(
                    move || match admin_in.set_service_policy(&u_msg, &p_msg, restart) {
                        Ok(r) => {
                            let rest_note = if r.restarted {
                                "service restarted"
                            } else {
                                "drop-in updated"
                            };
                            Ok(format!(
                                "Updated {} → '{}' ({}; daemon_reloaded={}).",
                                r.unit, r.policy, rest_note, r.reloaded
                            ))
                        }
                        Err(e) => Err(e.to_string()),
                    },
                ),
            );
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_remove_service_policy(move |raw_unit, restart| {
            let valid_unit = match validate_service_unit_name(raw_unit.as_str()) {
                Ok(u) => u,
                Err(err) => {
                    if let Some(app) = weak.upgrade() {
                        app.set_services_status_ok(false);
                        app.set_services_status_text(SharedString::from(err.to_string()));
                    }
                    return;
                }
            };
            let admin_in = admin_c.clone();
            let u_msg = valid_unit.clone();
            run_service_admin_op(
                weak.clone(),
                Arc::clone(&st_c),
                client_c.clone(),
                format!("Resetting {valid_unit} to default-deny via pkexec vpn-admin…"),
                Box::new(
                    move || match admin_in.remove_service_policy(&u_msg, restart) {
                        Ok(r) => Ok(format!(
                            "Reset {} to default-deny (restarted={}; daemon_reloaded={}).",
                            r.unit, r.restarted, r.reloaded
                        )),
                        Err(e) => Err(e.to_string()),
                    },
                ),
            );
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_restart_service(move |raw_unit| {
            let valid_unit = match validate_service_unit_name(raw_unit.as_str()) {
                Ok(u) => u,
                Err(err) => {
                    if let Some(app) = weak.upgrade() {
                        app.set_services_status_ok(false);
                        app.set_services_status_text(SharedString::from(err.to_string()));
                    }
                    return;
                }
            };
            let admin_in = admin_c.clone();
            let u_msg = valid_unit.clone();
            run_service_admin_op(
                weak.clone(),
                Arc::clone(&st_c),
                client_c.clone(),
                format!("Restarting {valid_unit} via pkexec vpn-admin…"),
                Box::new(move || match admin_in.restart_service(&u_msg) {
                    Ok(r) => Ok(format!("Restarted {} (restarted={}).", r.unit, r.restarted)),
                    Err(e) => Err(e.to_string()),
                }),
            );
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_services_search_changed(move |query| {
            let mut st = st_c.lock().unwrap();
            st.services_search = query.to_string();
            if let Some(app) = weak.upgrade() {
                sync_services_to_ui(&app, &st);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        ui.on_services_filter_changed(move |mode| {
            let mut st = st_c.lock().unwrap();
            st.services_filter = mode;
            if let Some(app) = weak.upgrade() {
                app.set_services_filter_mode(mode);
                sync_services_to_ui(&app, &st);
            }
        });
    }

    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_apply_preset(move |raw_id, restart| {
            let pid = raw_id.trim().to_owned();
            if pid.is_empty() {
                return;
            }
            let admin_in = admin_c.clone();
            let pid_lbl = pid.clone();
            run_service_admin_op(
                weak.clone(),
                Arc::clone(&st_c),
                client_c.clone(),
                format!("Applying '{pid}' service preset via pkexec vpn-admin…"),
                Box::new(move || {
                    let res = admin_in
                        .apply_presets(&[pid_lbl.as_str()], restart)
                        .map_err(|e| e.to_string())?;
                    Ok(format!(
                        "Applied '{pid_lbl}' service preset (units={}, daemon_reloaded={}).",
                        res.units_applied.join(","),
                        res.reloaded
                    ))
                }),
            );
        });
    }
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let admin_c = admin.clone();
        let client_c = client.clone();
        ui.on_apply_detected_presets(move |restart| {
            let admin_in = admin_c.clone();
            run_service_admin_op(
                weak.clone(),
                Arc::clone(&st_c),
                client_c.clone(),
                "Applying installed network service presets via pkexec vpn-admin…".to_owned(),
                Box::new(move || {
                    let res = admin_in
                        .apply_presets(&["detected"], restart)
                        .map_err(|e| e.to_string())?;
                    Ok(format!(
                        "Applied detected service presets (units={}, restarted={}).",
                        res.units_applied.len(),
                        res.restarted_units.len()
                    ))
                }),
            );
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

    let handle_picked_path = {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        let admin_c = admin.clone();
        let st_c = Arc::clone(&st_arc);
        move |kind: PickerKind, path: PathBuf, via: &'static str| {
            if let Some(app) = weak.upgrade() {
                match kind {
                    PickerKind::OpenConf => {
                        load_and_preview_conf(&app, &st_c, &admin_c, &path, via);
                    }
                    PickerKind::OpenTheme => match ThemeConfig::load_from_file(&path) {
                        Ok(validated) => {
                            *theme_arc.lock().unwrap() = validated.config.clone();
                            let persist_note = match default_theme_config_path() {
                                Some(dst) => match validated.config.save_to_file(&dst) {
                                    Ok(()) => format!(" · saved to {}", dst.display()),
                                    Err(err) => format!(" (persist warning: {err})"),
                                },
                                None => String::new(),
                            };
                            let name = validated.config.resolve().theme_name;
                            app.set_theme_status_ok(true);
                            app.set_theme_status_text(SharedString::from(format!(
                                "Imported '{name}' from {} ({via}){persist_note}",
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
                        let name = cfg.resolve().theme_name;
                        match cfg.save_to_file(&path) {
                            Ok(()) => {
                                app.set_theme_status_ok(true);
                                app.set_theme_status_text(SharedString::from(format!(
                                    "Exported '{name}' to {} ({via})",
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
                    app.set_fallback_error(SharedString::from(
                        "Please enter or choose a file path.",
                    ));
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
                                app.set_preview_error(SharedString::from(
                                    "File selection cancelled.",
                                ));
                            } else {
                                app.set_theme_status_text(SharedString::from(
                                    "Theme dialog cancelled.",
                                ));
                            }
                        }
                    }
                    PickOutcome::UseBuiltinFallback { reason } => open_b(kind, Some(reason)),
                });
            });
        }
    };

    // Appearance (Theme v2 structured live controls + Import / Export / Reset)
    let cli_theme_override = opts.theme_path.is_some();
    {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        ui.on_set_theme_mode(move |raw_mode| {
            if let Some(app) = weak.upgrade() {
                let target = if raw_mode.trim().eq_ignore_ascii_case("light") {
                    ThemeAppearance::Light
                } else {
                    ThemeAppearance::Dark
                };
                apply_and_persist_theme_change(
                    &app,
                    &theme_arc,
                    &backend_lbl,
                    cli_theme_override,
                    |cfg| {
                        cfg.clear_legacy_overrides();
                        cfg.mode = target;
                    },
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        ui.on_set_theme_accent(move |raw_accent| {
            if let Some(app) = weak.upgrade()
                && let Ok(parsed) = ThemeAccent::parse(raw_accent.as_str())
            {
                apply_and_persist_theme_change(
                    &app,
                    &theme_arc,
                    &backend_lbl,
                    cli_theme_override,
                    |cfg| {
                        cfg.clear_legacy_overrides();
                        cfg.accent = parsed;
                    },
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        ui.on_set_theme_density(move |raw_density| {
            if let Some(app) = weak.upgrade() {
                let target = if raw_density.trim().eq_ignore_ascii_case("compact") {
                    ThemeDensity::Compact
                } else {
                    ThemeDensity::Comfortable
                };
                apply_and_persist_theme_change(
                    &app,
                    &theme_arc,
                    &backend_lbl,
                    cli_theme_override,
                    |cfg| {
                        cfg.clear_legacy_overrides();
                        cfg.density = target;
                    },
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        ui.on_set_theme_glass_accents(move |enabled| {
            if let Some(app) = weak.upgrade() {
                apply_and_persist_theme_change(
                    &app,
                    &theme_arc,
                    &backend_lbl,
                    cli_theme_override,
                    |cfg| {
                        cfg.clear_legacy_overrides();
                        cfg.glass_accents = enabled;
                    },
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        ui.on_step_theme_corner_radius(move |delta| {
            if let Some(app) = weak.upgrade() {
                apply_and_persist_theme_change(
                    &app,
                    &theme_arc,
                    &backend_lbl,
                    cli_theme_override,
                    |cfg| {
                        cfg.clear_legacy_overrides();
                        cfg.corner_radius = (cfg.corner_radius + (delta as f32)).clamp(8.0, 20.0);
                    },
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        ui.on_step_theme_font_size(move |delta| {
            if let Some(app) = weak.upgrade() {
                apply_and_persist_theme_change(
                    &app,
                    &theme_arc,
                    &backend_lbl,
                    cli_theme_override,
                    |cfg| {
                        cfg.clear_legacy_overrides();
                        cfg.font_size = (cfg.font_size + (delta as f32)).clamp(11.0, 15.0);
                    },
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        ui.on_set_theme_window_opacity(move |opacity| {
            if let Some(app) = weak.upgrade() {
                apply_and_persist_theme_change(
                    &app,
                    &theme_arc,
                    &backend_lbl,
                    cli_theme_override,
                    |cfg| {
                        cfg.clear_legacy_overrides();
                        cfg.window_opacity = opacity.clamp(0.75, 1.0);
                    },
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        let theme_arc = Arc::clone(&current_theme);
        let backend_lbl = backend_label.clone();
        ui.on_reset_theme(move || {
            if let Some(app) = weak.upgrade() {
                apply_and_persist_theme_change(
                    &app,
                    &theme_arc,
                    &backend_lbl,
                    cli_theme_override,
                    |cfg| {
                        *cfg = ThemeConfig::macos_dark_default();
                    },
                );
            }
        });
    }
    {
        let sp = spawn_picker.clone();
        ui.on_import_theme(move || sp(PickerKind::OpenTheme, false));
    }
    {
        let sp = spawn_picker.clone();
        ui.on_export_theme(move || sp(PickerKind::SaveTheme, false));
    }
    // VPN Profiles file picking (portal auto -> zenity/Slint fallback, plus explicit built-in fallback)
    {
        let sp = spawn_picker.clone();
        ui.on_pick_conf_portal(move || sp(PickerKind::OpenConf, false));
    }
    {
        let ob = open_builtin_fallback.clone();
        ui.on_pick_conf_fallback(move || ob(PickerKind::OpenConf, None));
    }

    if opts.measure_startup {
        let weak = ui.as_weak();
        let timer = slint::Timer::default();
        timer.start(
            slint::TimerMode::SingleShot,
            Duration::from_millis(16),
            move || {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                println!("vpnd-manager ({backend_label}) startup_ms={ms:.2}");
                if let Some(app) = weak.upgrade() {
                    let _ = app.hide();
                }
            },
        );
        ui.run()?;
        return Ok(());
    }

    // Periodic 4-second live background refresh (skips overwriting dirty drafts in Settings)
    let refresh_timer = slint::Timer::default();
    {
        let weak = ui.as_weak();
        let st_c = Arc::clone(&st_arc);
        let client_c = client.clone();
        refresh_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_secs(4),
            move || {
                if let Some(app) = weak.upgrade() {
                    let tab = app.get_active_tab();
                    let heavy = matches!(tab, 0 | 3 | 4 | 5 | 6);
                    spawn_refresh(&app, &st_c, &client_c, heavy);
                }
            },
        );
    }

    ui.run()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_and_tabs() {
        let opts = parse_cli_from(
            [
                "--tab",
                "external",
                "--import",
                "/tmp/wg.conf",
                "--theme",
                "/tmp/t.toml",
                "--renderer",
                "skia",
                "--fallback-picker",
                "--ssd",
                "--size",
                "820x620",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        assert_eq!(opts.initial_tab, Some(4));
        assert_eq!(parse_tab_arg("services"), Some(6));
        assert_eq!(opts.import_path.as_deref(), Some(Path::new("/tmp/wg.conf")));
        assert_eq!(opts.theme_path.as_deref(), Some(Path::new("/tmp/t.toml")));
        assert_eq!(opts.renderer.as_deref(), Some("skia"));
        assert!(opts.fallback_picker);
        assert!(opts.ssd_mode);
        assert_eq!(opts.initial_size, Some((820, 620)));
        assert_eq!(parse_size_arg("bad"), None);
        assert_eq!(parse_size_arg("0x600"), None);
    }

    #[test]
    fn formats_bytes_and_uptime() {
        assert_eq!(state::fmt_bytes(512), "512.0 B");
        assert_eq!(state::fmt_bytes(2048), "2.0 KiB");
        assert_eq!(state::fmt_uptime(65), "1m 5s");
        assert_eq!(state::fmt_uptime(3661), "1h 1m 1s");
    }

    #[test]
    fn dispatches_picker_and_panel_flags_and_routes() {
        let pick_via_symlink = parse_cli_invocation(
            [
                "/usr/local/bin/vpnd-picker",
                "--app-id",
                "kitty",
                "--app-name",
                "Kitty",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        assert!(pick_via_symlink.pick_mode);
        assert!(!pick_via_symlink.panel_mode);
        assert_eq!(pick_via_symlink.app_id.as_deref(), Some("kitty"));
        assert_eq!(pick_via_symlink.app_name.as_deref(), Some("Kitty"));

        let panel_opts = parse_cli_invocation(
            ["/usr/local/bin/vpnd-manager", "--panel"]
                .into_iter()
                .map(str::to_owned),
        );
        assert!(!panel_opts.pick_mode);
        assert!(panel_opts.panel_mode);

        let mut app_defaults = std::collections::BTreeMap::new();
        app_defaults.insert("kitty".to_owned(), "m0".to_owned());
        let st = StatusResponse {
            ok: true,
            firewall_ok: true,
            firewall_error: None,
            direct_cgroups_ok: true,
            missing_direct_cgroups: Vec::new(),
            direct_cgroup_level: Some(2),
            state: vpnd_core::DaemonState {
                global_enabled: true,
                global_route: "m0".to_owned(),
                follow_global: false,
                always_open_picker: false,
                app_defaults,
            },
            profiles: vec!["m0".to_owned(), "warp1".to_owned()],
            current_namespaces: std::collections::BTreeMap::new(),
            effective_global: "m0".to_owned(),
            active_units: std::collections::BTreeMap::new(),
            last_tamper_event: None,
            notify_blocked_services: true,
            recent_blocked_services: Vec::new(),
            last_blocked_event: None,
            error: None,
        };
        let rows = build_picker_routes(&st, "kitty");
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].key.as_str(), "global");
        assert_eq!(rows[1].key.as_str(), "direct");
        assert_eq!(
            rows[1].subtitle.as_str(),
            "Host, LAN, Docker & Mesh Services"
        );
        assert_eq!(rows[2].key.as_str(), "offline");
        assert_eq!(rows[3].key.as_str(), "m0");
        assert!(rows[3].is_default);
        assert!(!rows[4].is_default);
    }

    #[test]
    fn loads_sample_light_theme_v2_and_falls_back_cleanly() {
        let sample = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("themes")
            .join("macos-light-sample.toml");
        let (loaded, ok, _msg) = load_startup_theme(Some(&sample)).expect("load sample");
        assert!(ok);
        assert_eq!(loaded.config.mode, ThemeAppearance::Light);
        assert_eq!(loaded.config.accent, ThemeAccent::Blue);
        assert_eq!(loaded.config.window_opacity, 1.0);
        assert!(loaded.config.glass_accents);
        assert_eq!(loaded.config.resolve().window_bg.a, 255);

        let missing = Path::new("/nonexistent/vpnd-theme-missing.toml");
        let (fb, fb_ok, _fb_msg) = load_startup_theme(Some(missing)).expect("fallback default");
        assert!(!fb_ok);
        assert_eq!(fb.config, ThemeConfig::macos_dark_default());
    }
}
