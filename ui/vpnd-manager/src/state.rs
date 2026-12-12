use slint::{Model, ModelRc, SharedString, VecModel};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use vpnd_core::{
    AutostartDesktopEntry, ConfigSnapshot, DesktopAppEntry, DetailsBody, DiagnosticsSnapshot,
    ExternalSnapshot, MasterSnapshot, MasterStateKind, ProfileMeta, ProfilesSnapshot,
    SYSTEM_CRITICAL_LABEL, ServicePolicyInfo, ServicesSnapshot, StatusResponse,
    SystemCriticalServiceInfo, VpndClient, VpndConfig, discover_autostart_apps,
    discover_desktop_apps, read_master_snapshot,
};

use crate::{
    ActiveAppItem, AppWindow, AutostartItem, ContainerItem, DesktopAppItem,
    DiscoveredAutostartItem, ExternalVpnItem, LogLineItem, ProfileItem, RouteOptionItem,
    RuntimeStatusItem, ServiceEntryItem, SystemCriticalServiceItem, TunnelItem,
};

pub(crate) fn update_model_in_place<T: Clone + PartialEq + 'static>(
    current: ModelRc<T>,
    next: Vec<T>,
    id_eq: impl Fn(&T, &T) -> bool,
    setter: impl FnOnce(ModelRc<T>),
) {
    if let Some(vec_model) = current.as_any().downcast_ref::<VecModel<T>>()
        && vec_model.row_count() == next.len()
        && next
            .iter()
            .enumerate()
            .all(|(idx, item)| vec_model.row_data(idx).is_some_and(|cur| id_eq(&cur, item)))
    {
        for (idx, item) in next.into_iter().enumerate() {
            if vec_model.row_data(idx).as_ref() != Some(&item) {
                vec_model.set_row_data(idx, item);
            }
        }
        return;
    }
    setter(ModelRc::from(Rc::new(VecModel::from(next))));
}

pub(crate) fn route_opt_eq(a: &RouteOptionItem, b: &RouteOptionItem) -> bool {
    a.key == b.key && a.label == b.label
}

#[derive(Debug, Default)]
pub struct ControllerState {
    pub master: MasterSnapshot,
    pub daemon_online: bool,
    pub daemon_error: Option<String>,
    pub status: Option<StatusResponse>,
    pub details: Option<DetailsBody>,
    pub profiles: Option<ProfilesSnapshot>,
    pub config_snap: Option<ConfigSnapshot>,
    pub diagnostics: Option<DiagnosticsSnapshot>,
    pub external: Option<ExternalSnapshot>,
    pub services: Option<ServicesSnapshot>,
    pub discovered_apps: Vec<DesktopAppEntry>,
    pub discovered_autostart: Vec<AutostartDesktopEntry>,

    pub saved_config: VpndConfig,
    pub draft_config: VpndConfig,
    pub config_dirty: bool,

    pub saved_autostart: BTreeMap<String, String>,
    pub draft_autostart: BTreeMap<String, String>,
    pub autostart_dirty: bool,

    pub preview_file_path: Option<PathBuf>,
    pub existing_profile_names: Vec<String>,

    pub apps_search: String,
    pub apps_filter: i32,
    pub services_search: String,
    pub services_filter: i32,
    pub diag_log_limit: u16,
    pub diag_log_filter: String,
}

#[derive(Debug)]
pub struct FetchedBundle {
    pub master: MasterSnapshot,
    pub status: Result<StatusResponse, String>,
    pub details: Option<DetailsBody>,
    pub profiles: Option<ProfilesSnapshot>,
    pub config_snap: Option<ConfigSnapshot>,
    pub diagnostics: Option<DiagnosticsSnapshot>,
    pub external: Option<ExternalSnapshot>,
    pub services: Option<ServicesSnapshot>,
    pub discovered_apps: Vec<DesktopAppEntry>,
    pub discovered_autostart: Vec<AutostartDesktopEntry>,
}

pub fn fetch_all_bundle(client: &VpndClient, log_lines: u16, include_heavy: bool) -> FetchedBundle {
    let master = read_master_snapshot();
    let discovered_apps = discover_desktop_apps();
    let discovered_autostart = discover_autostart_apps();

    let status_res = client.status().map_err(|e| e.to_string());
    if status_res.is_err() {
        return FetchedBundle {
            master,
            status: status_res,
            details: None,
            profiles: None,
            config_snap: None,
            diagnostics: None,
            external: None,
            services: None,
            discovered_apps,
            discovered_autostart,
        };
    }

    let details = client.details().ok().and_then(|d| d.details);
    let profiles = client.get_profiles().ok();
    let config_snap = client.get_config().ok();
    let (diagnostics, external, services) = if include_heavy {
        (
            client.get_diagnostics(log_lines).ok(),
            client.get_external().ok(),
            client.get_services().ok(),
        )
    } else {
        (None, None, None)
    };

    FetchedBundle {
        master,
        status: status_res,
        details,
        profiles,
        config_snap,
        diagnostics,
        external,
        services,
        discovered_apps,
        discovered_autostart,
    }
}

pub fn default_theme_config_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(xdg).join("vpnd-manager").join("theme.toml"));
    }
    std::env::var_os("HOME").filter(|s| !s.is_empty()).map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("vpnd-manager")
            .join("theme.toml")
    })
}

pub fn fmt_bytes(n: u64) -> String {
    let mut v = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB"] {
        if v < 1024.0 {
            return format!("{v:.1} {unit}");
        }
        v /= 1024.0;
    }
    format!("{v:.1} TiB")
}

pub fn fmt_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m {rem}s")
    } else if mins > 0 {
        format!("{mins}m {rem}s")
    } else {
        format!("{rem}s")
    }
}

pub fn merge_bundle(st: &mut ControllerState, bundle: FetchedBundle) {
    st.master = bundle.master;
    st.discovered_apps = bundle.discovered_apps;
    st.discovered_autostart = bundle.discovered_autostart;

    match bundle.status {
        Ok(s) => {
            st.daemon_online = true;
            st.daemon_error = None;
            st.existing_profile_names = s.profiles.clone();
            st.status = Some(s);
        }
        Err(err) => {
            st.daemon_online = false;
            st.daemon_error = Some(err);
            st.status = None;
        }
    }
    if bundle.details.is_some() {
        st.details = bundle.details;
    } else if !st.daemon_online {
        st.details = None;
    }
    if let Some(p) = bundle.profiles {
        st.existing_profile_names = p.profiles.iter().filter_map(|m| m.name.clone()).collect();
        st.profiles = Some(p);
    } else if !st.daemon_online {
        st.profiles = None;
    }
    if let Some(c) = bundle.config_snap {
        st.saved_config = c.config.clone();
        if !st.config_dirty {
            st.draft_config = c.config.clone();
        }
        st.saved_autostart = c.autostart.clone();
        if !st.autostart_dirty {
            st.draft_autostart = c.autostart.clone();
        }
        st.config_snap = Some(c);
    }
    if bundle.diagnostics.is_some() {
        st.diagnostics = bundle.diagnostics;
    } else if !st.daemon_online {
        st.diagnostics = None;
    }
    if bundle.external.is_some() {
        st.external = bundle.external;
    } else if !st.daemon_online {
        st.external = None;
    }
    if bundle.services.is_some() {
        st.services = bundle.services;
    } else if !st.daemon_online {
        st.services = None;
    }
}

pub fn apply_state_to_ui(ui: &AppWindow, st: &ControllerState) {
    ui.set_master_state_raw(SharedString::from(st.master.raw_state.as_str()));
    ui.set_master_state_label(SharedString::from(st.master.kind.label()));
    ui.set_master_reason(SharedString::from(st.master.reason.as_str()));
    let nics_model: Vec<SharedString> = st
        .master
        .pending_disabled_nics
        .iter()
        .map(|s| SharedString::from(s.as_str()))
        .collect();
    ui.set_pending_disabled_nics(ModelRc::from(Rc::new(VecModel::from(nics_model))));

    ui.set_daemon_online(st.daemon_online);

    if let Some(ref status) = st.status {
        ui.set_daemon_status_text(SharedString::from(format!(
            "Connected to /run/vpnd/vpnd.sock · {} profile(s) · {} active unit(s)",
            status.profiles.len(),
            status.active_units.len()
        )));
        ui.set_firewall_ok(status.firewall_ok);
        ui.set_firewall_text(SharedString::from(if status.firewall_ok {
            format!(
                "ACTIVE (inet app_gate · cgroup lvl {})",
                status.direct_cgroup_level.unwrap_or(0)
            )
        } else {
            status
                .firewall_error
                .clone()
                .unwrap_or_else(|| "ERROR".to_owned())
        }));
        ui.set_direct_cgroups_ok(status.direct_cgroups_ok);
        ui.set_direct_cgroups_text(SharedString::from(if status.direct_cgroups_ok {
            "OK".to_owned()
        } else {
            format!("DEGRADED ({} missing)", status.missing_direct_cgroups.len())
        }));

        ui.set_global_enabled(status.state.global_enabled);
        ui.set_global_route(SharedString::from(status.state.global_route.as_str()));
        ui.set_effective_global(SharedString::from(status.effective_global.as_str()));
        ui.set_follow_global(status.state.follow_global);
        ui.set_always_open_picker(status.state.always_open_picker);

        let mut g_opts = Vec::new();
        for prof in &status.profiles {
            g_opts.push(RouteOptionItem {
                key: SharedString::from(prof.as_str()),
                label: SharedString::from(format!("{prof}.conf")),
            });
        }
        g_opts.push(RouteOptionItem {
            key: SharedString::from("direct"),
            label: SharedString::from("Direct Internet"),
        });
        g_opts.push(RouteOptionItem {
            key: SharedString::from("offline"),
            label: SharedString::from("No Internet"),
        });
        update_model_in_place(
            ui.get_global_route_options(),
            g_opts.clone(),
            route_opt_eq,
            |m| ui.set_global_route_options(m),
        );

        let mut app_opts = Vec::with_capacity(g_opts.len() + 1);
        app_opts.push(RouteOptionItem {
            key: SharedString::from("global"),
            label: SharedString::from("Global"),
        });
        app_opts.extend(g_opts);
        let mut app_default_opts = Vec::with_capacity(app_opts.len() + 1);
        app_default_opts.push(RouteOptionItem {
            key: SharedString::from(""),
            label: SharedString::from("Ask (Unset)"),
        });
        app_default_opts.extend(app_opts.iter().cloned());
        update_model_in_place(ui.get_app_route_options(), app_opts, route_opt_eq, |m| {
            ui.set_app_route_options(m)
        });
        update_model_in_place(
            ui.get_app_default_route_options(),
            app_default_opts,
            route_opt_eq,
            |m| ui.set_app_default_route_options(m),
        );

        let mut svc_opts = vec![
            RouteOptionItem {
                key: SharedString::from("block"),
                label: SharedString::from("Block"),
            },
            RouteOptionItem {
                key: SharedString::from("direct"),
                label: SharedString::from("Direct Internet"),
            },
            RouteOptionItem {
                key: SharedString::from("global"),
                label: SharedString::from("Follow Global"),
            },
        ];
        for prof in &status.profiles {
            svc_opts.push(RouteOptionItem {
                key: SharedString::from(prof.as_str()),
                label: SharedString::from(format!("{prof}.conf")),
            });
        }
        update_model_in_place(
            ui.get_service_route_options(),
            svc_opts,
            route_opt_eq,
            |m| ui.set_service_route_options(m),
        );

        let active_items: Vec<ActiveAppItem> = status
            .active_units
            .iter()
            .map(|(unit, u)| ActiveAppItem {
                unit: SharedString::from(unit.as_str()),
                app_id: SharedString::from(u.app_id.as_str()),
                route: SharedString::from(u.route.as_str()),
                namespace: SharedString::from(u.ns.as_deref().unwrap_or("")),
            })
            .collect();
        ui.set_active_apps(ModelRc::from(Rc::new(VecModel::from(active_items))));
    } else {
        let offline_msg = match st.master.kind {
            MasterStateKind::OffBypass => {
                "Master OFF — vpnd.service stopped (bypass active for new launches)".to_owned()
            }
            MasterStateKind::Degraded
            | MasterStateKind::Transitioning
            | MasterStateKind::Untrusted => {
                format!(
                    "Master {} — Fail-Closed ({})",
                    st.master.kind.label(),
                    st.master.reason
                )
            }
            MasterStateKind::On => format!(
                "Daemon offline (Fail-Closed): {}",
                st.daemon_error.as_deref().unwrap_or("unreachable")
            ),
        };
        ui.set_daemon_status_text(SharedString::from(offline_msg));
        ui.set_firewall_ok(false);
        ui.set_firewall_text(SharedString::from(
            if st.master.kind == MasterStateKind::OffBypass {
                "Stopped (Master OFF)"
            } else {
                "Unavailable"
            },
        ));
        ui.set_direct_cgroups_ok(false);
        ui.set_direct_cgroups_text(SharedString::from("-"));
        ui.set_effective_global(SharedString::from(
            if st.master.kind == MasterStateKind::OffBypass {
                "bypass"
            } else {
                "offline"
            },
        ));
        ui.set_active_apps(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));

        let fallback_opts = vec![
            RouteOptionItem {
                key: SharedString::from("global"),
                label: SharedString::from("Global"),
            },
            RouteOptionItem {
                key: SharedString::from("direct"),
                label: SharedString::from("Direct Internet"),
            },
            RouteOptionItem {
                key: SharedString::from("offline"),
                label: SharedString::from("No Internet"),
            },
        ];
        let mut fallback_default_opts = Vec::with_capacity(fallback_opts.len() + 1);
        fallback_default_opts.push(RouteOptionItem {
            key: SharedString::from(""),
            label: SharedString::from("Ask (Unset)"),
        });
        fallback_default_opts.extend(fallback_opts.iter().cloned());
        update_model_in_place(
            ui.get_app_route_options(),
            fallback_opts,
            route_opt_eq,
            |m| ui.set_app_route_options(m),
        );
        update_model_in_place(
            ui.get_app_default_route_options(),
            fallback_default_opts,
            route_opt_eq,
            |m| ui.set_app_default_route_options(m),
        );

        let fallback_svc_opts = vec![
            RouteOptionItem {
                key: SharedString::from("block"),
                label: SharedString::from("Block"),
            },
            RouteOptionItem {
                key: SharedString::from("direct"),
                label: SharedString::from("Direct Internet"),
            },
            RouteOptionItem {
                key: SharedString::from("global"),
                label: SharedString::from("Follow Global"),
            },
        ];
        update_model_in_place(
            ui.get_service_route_options(),
            fallback_svc_opts,
            route_opt_eq,
            |m| ui.set_service_route_options(m),
        );
    }

    // Tunnels
    let tunnel_items: Vec<TunnelItem> = st
        .details
        .as_ref()
        .map(|d| {
            d.tunnels
                .iter()
                .map(|(name, t)| TunnelItem {
                    name: SharedString::from(name.as_str()),
                    namespace: SharedString::from(t.namespace.as_deref().unwrap_or("-")),
                    handshake: SharedString::from(
                        t.handshake_age_s
                            .map(|s| format!("{s}s ago"))
                            .unwrap_or_else(|| "no handshake".to_owned()),
                    ),
                    rx: SharedString::from(fmt_bytes(t.rx_bytes)),
                    tx: SharedString::from(fmt_bytes(t.tx_bytes)),
                    addresses: SharedString::from(if t.addresses.is_empty() {
                        "-".to_owned()
                    } else {
                        t.addresses.join(", ")
                    }),
                    dns: SharedString::from(if t.dns.is_empty() {
                        "None".to_owned()
                    } else {
                        t.dns.join(", ")
                    }),
                })
                .collect()
        })
        .unwrap_or_default();
    ui.set_tunnels(ModelRc::from(Rc::new(VecModel::from(tunnel_items))));

    // Profiles
    if let Some(ref prof_snap) = st.profiles {
        ui.set_pending_reload(prof_snap.pending_reload);
        let errs: Vec<SharedString> = prof_snap
            .profile_errors
            .iter()
            .map(|e| SharedString::from(e.as_str()))
            .collect();
        ui.set_profile_errors(ModelRc::from(Rc::new(VecModel::from(errs))));
        let p_items: Vec<ProfileItem> = prof_snap
            .profiles
            .iter()
            .map(profile_meta_to_item)
            .collect();
        ui.set_profiles(ModelRc::from(Rc::new(VecModel::from(p_items))));
    } else {
        ui.set_pending_reload(false);
        ui.set_profile_errors(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));
        ui.set_profiles(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));
    }

    sync_apps_list_to_ui(ui, st);
    sync_config_draft_to_ui(ui, st);
    sync_autostart_draft_to_ui(ui, st);
    sync_external_to_ui(ui, st);
    sync_diagnostics_to_ui(ui, st);
    sync_services_to_ui(ui, st);
}

fn profile_meta_to_item(m: &ProfileMeta) -> ProfileItem {
    let mut eps: Vec<String> = m
        .endpoints_v4
        .iter()
        .map(|e| format!("{}:{}", e.ip, e.port))
        .collect();
    eps.extend(
        m.endpoints_v6
            .iter()
            .map(|e| format!("[{}]:{}", e.ip, e.port)),
    );
    let peers_summary = if m.peers.is_empty() {
        "-".to_owned()
    } else {
        m.peers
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
    let tun_summary = match &m.tunnel {
        Some(t) => {
            let age = t
                .handshake_age_s
                .map(|s| format!("{s}s ago"))
                .unwrap_or_else(|| "no handshake".to_owned());
            format!(
                "handshake {age}, ↓{} ↑{}",
                fmt_bytes(t.rx_bytes),
                fmt_bytes(t.tx_bytes)
            )
        }
        None => "no tunnel".to_owned(),
    };
    let mode_txt = m.file_mode.as_deref().unwrap_or("?");
    let uid_ok = m.file_uid_ok == Some(true);
    let file_ok = mode_txt == "0600" && uid_ok;
    let file_status = format!(
        "mode {mode_txt} ({})",
        if uid_ok { "root:root" } else { "check owner" }
    );

    ProfileItem {
        name: SharedString::from(m.name.as_deref().unwrap_or("-")),
        hash: SharedString::from(m.hash.as_str()),
        pubkey: SharedString::from(m.interface_public_key.as_deref().unwrap_or("-")),
        addresses: SharedString::from(if m.addresses.is_empty() {
            "-".to_owned()
        } else {
            m.addresses.join(", ")
        }),
        dns: SharedString::from(if m.dns.is_empty() {
            "None".to_owned()
        } else {
            m.dns.join(", ")
        }),
        mtu: SharedString::from(m.mtu.to_string()),
        listen_port: SharedString::from(
            m.listen_port
                .map(|p| p.to_string())
                .unwrap_or_else(|| "Auto".to_owned()),
        ),
        endpoints: SharedString::from(if eps.is_empty() {
            "-".to_owned()
        } else {
            eps.join(", ")
        }),
        peers_summary: SharedString::from(peers_summary),
        has_private_key: m.has_private_key,
        has_psk: m.has_preshared_key,
        is_global_route: m.is_global_route,
        active_namespace: SharedString::from(m.active_namespace.as_deref().unwrap_or("")),
        tunnel_summary: SharedString::from(tun_summary),
        file_status: SharedString::from(file_status),
        file_ok,
    }
}

pub fn build_desktop_app_items(st: &ControllerState) -> (Vec<DesktopAppItem>, usize) {
    let app_defaults = st
        .status
        .as_ref()
        .map(|s| &s.state.app_defaults)
        .cloned()
        .unwrap_or_default();

    let mut active_by_app: BTreeMap<String, String> = BTreeMap::new();
    if let Some(ref status) = st.status {
        for u in status.active_units.values() {
            active_by_app
                .entry(u.app_id.clone())
                .or_insert_with(|| u.route.clone());
        }
    }

    let mut known_ids: BTreeSet<String> = BTreeSet::new();
    let mut combined: Vec<DesktopAppEntry> = Vec::with_capacity(st.discovered_apps.len());
    for entry in &st.discovered_apps {
        known_ids.insert(entry.app_id.clone());
        combined.push(entry.clone());
    }
    for app_id in app_defaults.keys().chain(active_by_app.keys()) {
        if !known_ids.contains(app_id) {
            known_ids.insert(app_id.clone());
            combined.push(DesktopAppEntry {
                app_id: app_id.clone(),
                name: app_id.clone(),
                comment: "Configured or running outside standard .desktop directories".to_owned(),
                exec: String::new(),
                is_terminal: false,
                is_flatpak: false,
                is_appimage: false,
                is_wrapped: false,
                source: "Custom".to_owned(),
            });
        }
    }

    let total = combined.len();
    let query = st.apps_search.trim().to_ascii_lowercase();
    let eff_global = st
        .status
        .as_ref()
        .map(|s| s.effective_global.as_str())
        .unwrap_or("direct");
    let follow_global = st
        .status
        .as_ref()
        .map(|s| s.state.follow_global)
        .unwrap_or(false);

    let mut items = Vec::new();
    for entry in combined {
        let saved_default = app_defaults.get(&entry.app_id).cloned().unwrap_or_default();
        let active_route = active_by_app
            .get(&entry.app_id)
            .cloned()
            .unwrap_or_default();

        if !query.is_empty()
            && !entry.name.to_ascii_lowercase().contains(&query)
            && !entry.app_id.to_ascii_lowercase().contains(&query)
        {
            continue;
        }
        match st.apps_filter {
            1 if saved_default.is_empty() => continue,
            2 if active_route.is_empty() => continue,
            3 if entry.is_wrapped || entry.source == "Custom" => continue,
            _ => {}
        }

        let target_effective = if follow_global || saved_default == "global" {
            eff_global
        } else {
            saved_default.as_str()
        };
        let active_mismatch = !active_route.is_empty()
            && !target_effective.is_empty()
            && active_route != target_effective;

        items.push(DesktopAppItem {
            app_id: SharedString::from(entry.app_id.as_str()),
            name: SharedString::from(entry.name.as_str()),
            comment: SharedString::from(entry.comment.as_str()),
            source: SharedString::from(entry.source.as_str()),
            is_terminal: entry.is_terminal,
            is_flatpak: entry.is_flatpak,
            is_appimage: entry.is_appimage,
            is_wrapped: entry.is_wrapped,
            saved_default: SharedString::from(saved_default),
            active_route: SharedString::from(active_route),
            active_mismatch,
        });
    }

    (items, total)
}

pub fn sync_apps_list_to_ui(ui: &AppWindow, st: &ControllerState) {
    let (items, total) = build_desktop_app_items(st);
    ui.set_apps_filter_mode(st.apps_filter);
    ui.set_total_apps_count(total as i32);
    update_model_in_place(
        ui.get_desktop_apps(),
        items,
        |a, b| a.app_id == b.app_id,
        |m| ui.set_desktop_apps(m),
    );
}

pub fn sync_config_draft_to_ui(ui: &AppWindow, st: &ControllerState) {
    if let Some(ref snap) = st.config_snap {
        ui.set_config_matches_running(snap.config_matches_running);
        ui.set_config_error(SharedString::from(
            snap.config_error.as_deref().unwrap_or(""),
        ));
        ui.set_autostart_error(SharedString::from(
            snap.autostart_error.as_deref().unwrap_or(""),
        ));
    }
    ui.set_config_dirty(st.config_dirty);
    let dns: Vec<SharedString> = st
        .draft_config
        .direct_dns
        .iter()
        .map(|s| SharedString::from(s.as_str()))
        .collect();
    ui.set_direct_dns(ModelRc::from(Rc::new(VecModel::from(dns))));
    ui.set_single_instance_policy(SharedString::from(
        st.draft_config.single_instance_policy.as_str(),
    ));
    ui.set_emergency_nic_scope(SharedString::from(
        st.draft_config.emergency_nic_scope.as_str(),
    ));
    ui.set_terminal_input(SharedString::from(st.draft_config.terminal.as_str()));
    let multi: Vec<SharedString> = st
        .draft_config
        .multi_instance_apps
        .iter()
        .map(|s| SharedString::from(s.as_str()))
        .collect();
    ui.set_multi_instance_apps(ModelRc::from(Rc::new(VecModel::from(multi))));
    let tcp: Vec<SharedString> = st
        .draft_config
        .allowed_loopback_tcp_ports
        .iter()
        .map(|p| SharedString::from(p.to_string()))
        .collect();
    ui.set_lo_tcp_ports(ModelRc::from(Rc::new(VecModel::from(tcp))));
    let udp: Vec<SharedString> = st
        .draft_config
        .allowed_loopback_udp_ports
        .iter()
        .map(|p| SharedString::from(p.to_string()))
        .collect();
    ui.set_lo_udp_ports(ModelRc::from(Rc::new(VecModel::from(udp))));
}

pub fn sync_autostart_draft_to_ui(ui: &AppWindow, st: &ControllerState) {
    ui.set_autostart_dirty(st.autostart_dirty);
    let entries: Vec<AutostartItem> = st
        .draft_autostart
        .iter()
        .map(|(app_id, route)| AutostartItem {
            app_id: SharedString::from(app_id.as_str()),
            route: SharedString::from(route.as_str()),
        })
        .collect();
    update_model_in_place(
        ui.get_autostart_entries(),
        entries,
        |a, b| a.app_id == b.app_id,
        |m| ui.set_autostart_entries(m),
    );

    let disc: Vec<DiscoveredAutostartItem> = st
        .discovered_autostart
        .iter()
        .map(|d| DiscoveredAutostartItem {
            app_id: SharedString::from(d.app_id.as_str()),
            name: SharedString::from(d.name.as_str()),
            source: SharedString::from(d.source.as_str()),
        })
        .collect();
    ui.set_discovered_autostart(ModelRc::from(Rc::new(VecModel::from(disc))));
}

fn sync_external_to_ui(ui: &AppWindow, st: &ControllerState) {
    if let Some(ref ext) = st.external {
        ui.set_separated_label(SharedString::from(if ext.label.is_empty() {
            "Separated · Not routed by vpnd"
        } else {
            ext.label.as_str()
        }));
        ui.set_external_warning_active(ext.external_vpn_owns_default_route || ext.warning.active);
        ui.set_external_warning_message(SharedString::from(
            ext.warning.message.as_deref().unwrap_or(""),
        ));
        ui.set_external_warning_interfaces(SharedString::from(ext.warning.interfaces.join(", ")));

        let vpns: Vec<ExternalVpnItem> = ext
            .external_vpns
            .iter()
            .map(|v| {
                let mut details = Vec::new();
                if let Some(ref s) = v.service_state {
                    details.push(format!("service={s}"));
                }
                if let Some(ref bs) = v.backend_state {
                    details.push(format!("backend={bs}"));
                }
                if let Some(ex) = v.exit_node_active {
                    details.push(format!("exit_node={ex}"));
                }
                if let Some(mg) = v.management_connected {
                    details.push(format!("management={mg}"));
                }
                if !v.units.is_empty() {
                    details.push(format!("units={}", v.units.join(",")));
                }
                ExternalVpnItem {
                    name: SharedString::from(v.name.as_str()),
                    tool: SharedString::from(v.tool.as_str()),
                    state: SharedString::from(if v.active { "active" } else { "inactive" }),
                    detail: SharedString::from(details.join(" · ")),
                    interfaces: SharedString::from(v.interfaces.join(", ")),
                    label: SharedString::from(if v.label.is_empty() {
                        "Separated · Not routed by vpnd"
                    } else {
                        v.label.as_str()
                    }),
                }
            })
            .collect();
        ui.set_external_vpns(ModelRc::from(Rc::new(VecModel::from(vpns))));

        let runtimes: Vec<RuntimeStatusItem> = ext
            .runtimes
            .iter()
            .map(|(name, rt)| RuntimeStatusItem {
                name: SharedString::from(name.as_str()),
                installed: rt.installed,
                active: rt.active,
                state: SharedString::from(rt.service_state.as_str()),
                error: SharedString::from(rt.error.as_deref().unwrap_or("")),
            })
            .collect();
        ui.set_container_runtimes(ModelRc::from(Rc::new(VecModel::from(runtimes))));

        let containers: Vec<ContainerItem> = ext
            .containers
            .iter()
            .map(|c| ContainerItem {
                name: SharedString::from(c.name.as_str()),
                runtime: SharedString::from(c.runtime.as_str()),
                id: SharedString::from(c.id.as_str()),
                image: SharedString::from(c.image.as_str()),
                state: SharedString::from(c.state.as_str()),
                status: SharedString::from(c.status.as_str()),
                networks: SharedString::from(c.networks.as_str()),
                ports: SharedString::from(c.ports.as_str()),
                is_gluetun: c.is_gluetun,
                label: SharedString::from(if c.label.is_empty() {
                    "Separated · Not routed by vpnd"
                } else {
                    c.label.as_str()
                }),
            })
            .collect();
        ui.set_containers(ModelRc::from(Rc::new(VecModel::from(containers))));

        let bridges: Vec<SharedString> = ext
            .bridges
            .iter()
            .map(|b| SharedString::from(format!("{} ({}, {})", b.ifname, b.kind, b.operstate)))
            .collect();
        ui.set_bridges(ModelRc::from(Rc::new(VecModel::from(bridges))));

        let routes: Vec<SharedString> = ext
            .default_routes
            .iter()
            .map(|r| {
                let gw = r
                    .gateway
                    .as_deref()
                    .map(|g| format!(" via {g}"))
                    .unwrap_or_default();
                let met = r.metric.map(|m| format!(" metric {m}")).unwrap_or_default();
                SharedString::from(format!("{} dev {}{gw}{met}", r.family, r.dev))
            })
            .collect();
        ui.set_default_routes(ModelRc::from(Rc::new(VecModel::from(routes))));
        ui.set_veth_count(ext.veth_count as i32);
    } else {
        ui.set_external_warning_active(false);
        ui.set_external_vpns(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));
        ui.set_container_runtimes(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));
        ui.set_containers(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));
        ui.set_bridges(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));
        ui.set_default_routes(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));
        ui.set_veth_count(0);
    }
}

pub fn sync_logs_to_ui(ui: &AppWindow, st: &ControllerState) {
    let filter = st.diag_log_filter.trim().to_ascii_lowercase();
    let lines: Vec<LogLineItem> = st
        .diagnostics
        .as_ref()
        .map(|d| {
            d.diagnostics
                .recent_logs
                .iter()
                .filter(|ln| filter.is_empty() || ln.to_ascii_lowercase().contains(&filter))
                .map(|ln| LogLineItem {
                    text: SharedString::from(ln.as_str()),
                })
                .collect()
        })
        .unwrap_or_default();
    ui.set_diag_logs(ModelRc::from(Rc::new(VecModel::from(lines))));
}

fn sync_diagnostics_to_ui(ui: &AppWindow, st: &ControllerState) {
    if let Some(ref diag) = st.diagnostics {
        let b = &diag.diagnostics;
        ui.set_daemon_pid_uptime(SharedString::from(format!(
            "PID {} · uptime {} · sets_initialized={}",
            b.daemon.pid,
            fmt_uptime(b.daemon.uptime_s),
            b.daemon.sets_initialized
        )));
        ui.set_systemd_cgroup_text(SharedString::from(format!(
            "systemd {} · cgroup_v2={}",
            b.daemon
                .systemd_version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "?".to_owned()),
            b.daemon.cgroup_v2_ok
        )));
        ui.set_master_summary(SharedString::from(format!(
            "{} ({})",
            b.master.master_state.state,
            if b.master.master_state.reason.is_empty() {
                "ok"
            } else {
                b.master.master_state.reason.as_str()
            }
        )));
        ui.set_emergency_scope(SharedString::from(b.master.emergency_nic_scope.as_str()));

        ui.set_firewall_summary(SharedString::from(if b.firewall.active {
            format!(
                "ACTIVE (cgroup level {}, direct_cgroups_ok={})",
                b.firewall.direct_cgroup_level.unwrap_or(0),
                b.firewall.direct_cgroups_ok
            )
        } else {
            b.firewall
                .error
                .clone()
                .unwrap_or_else(|| "ERROR".to_owned())
        }));
        ui.set_firewall_sets_summary(SharedString::from(format!(
            "wg_v4={} · wg_v6={} · lo_tcp={:?} · lo_udp={:?} · direct_cgroups={}",
            b.firewall.sets.wg_endpoints_v4_count,
            b.firewall.sets.wg_endpoints_v6_count,
            b.firewall.sets.lo_tcp_ports,
            b.firewall.sets.lo_udp_ports,
            b.firewall.sets.direct_cgroups_count
        )));
        ui.set_direct_cgroups_list(SharedString::from(
            if b.firewall.sets.direct_cgroups.is_empty() {
                "None".to_owned()
            } else {
                b.firewall.sets.direct_cgroups.join(", ")
            },
        ));
        let miss_txt = b
            .firewall
            .missing_direct_cgroups
            .iter()
            .filter_map(|m| {
                m.unit
                    .as_deref()
                    .map(|u| format!("{u}: {}", m.reason.as_deref().unwrap_or("missing")))
            })
            .collect::<Vec<_>>()
            .join("; ");
        ui.set_missing_direct_summary(SharedString::from(miss_txt));
        ui.set_tamper_summary(SharedString::from(
            b.firewall
                .last_tamper_event
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or_default(),
        ));

        ui.set_resolv_summary(SharedString::from(format!(
            "mode={} · target={}",
            b.dns.resolv_mode.as_deref().unwrap_or("-"),
            b.dns.resolv_target.as_deref().unwrap_or("-")
        )));
        ui.set_dns_probe_summary(SharedString::from(format!(
            "servers={} · probe_cached_ok={}",
            b.dns.direct_dns.join(", "),
            b.dns.dns_probe_cached_ok
        )));
        ui.set_dns_gens_summary(SharedString::from(
            if b.dns.active_dns_generations.is_empty() {
                "None".to_owned()
            } else {
                b.dns.active_dns_generations.join(", ")
            },
        ));
        ui.set_nm_conn_summary(SharedString::from(if b.dns.nm_connectivity_managed {
            "Managed (99-vpnd-connectivity.conf active)"
        } else {
            "Not managed by vpnd"
        }));

        let orphans: Vec<String> = b
            .runtime
            .orphan_netns
            .iter()
            .map(|o| format!("{} (pids={})", o.namespace, o.has_pids))
            .collect();
        ui.set_orphan_netns_summary(SharedString::from(if orphans.is_empty() {
            "None".to_owned()
        } else {
            orphans.join(", ")
        }));
        ui.set_profile_errors_summary(SharedString::from(if b.runtime.profile_errors.is_empty() {
            "None".to_owned()
        } else {
            b.runtime.profile_errors.join("; ")
        }));
    } else {
        ui.set_daemon_pid_uptime(SharedString::from("-"));
        ui.set_systemd_cgroup_text(SharedString::from("-"));
        ui.set_master_summary(SharedString::from(st.master.kind.label()));
        ui.set_firewall_summary(SharedString::from("Unavailable (daemon offline)"));
        ui.set_firewall_sets_summary(SharedString::from("-"));
        ui.set_direct_cgroups_list(SharedString::from("None"));
        ui.set_missing_direct_summary(SharedString::from(""));
        ui.set_tamper_summary(SharedString::from(""));
        ui.set_resolv_summary(SharedString::from("-"));
        ui.set_dns_probe_summary(SharedString::from("-"));
        ui.set_dns_gens_summary(SharedString::from("-"));
        ui.set_nm_conn_summary(SharedString::from("-"));
        ui.set_orphan_netns_summary(SharedString::from("None"));
        ui.set_profile_errors_summary(SharedString::from("None"));
    }
    sync_logs_to_ui(ui, st);
}

pub fn check_profile_collision(name: &str, existing: &[String]) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty() && existing.iter().any(|p| p == trimmed)
}

pub fn populate_fallback_dir(ui: &AppWindow, dir: &Path, kind: crate::picker::PickerKind) {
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
                        crate::picker::PickerKind::OpenConf if ext != "conf" => return None,
                        crate::picker::PickerKind::OpenTheme
                        | crate::picker::PickerKind::SaveTheme
                            if ext != "toml" =>
                        {
                            return None;
                        }
                        _ => {}
                    }
                }
                Some((!is_dir, name, path))
            })
            .collect();
        items.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase()))
        });
        for (not_dir, name, path) in items {
            entries.push(crate::FallbackEntry {
                name: SharedString::from(name),
                is_dir: !not_dir,
                path: SharedString::from(path.display().to_string()),
            });
        }
    }
    ui.set_fallback_entries(ModelRc::from(Rc::new(VecModel::from(entries))));
}

pub fn fmt_relative_epoch(epoch: u64, now_epoch: u64) -> String {
    if epoch == 0 {
        return String::new();
    }
    let diff = now_epoch.saturating_sub(epoch);
    if diff < 5 {
        "just now".to_owned()
    } else if diff < 60 {
        format!("{diff}s ago")
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86_400 {
        format!("{}h ago", diff / 3600)
    } else {
        format!("{}d ago", diff / 86_400)
    }
}

fn clamp_i32(v: u64) -> i32 {
    v.min(i32::MAX as u64) as i32
}

fn service_info_to_item(s: &ServicePolicyInfo, now_epoch: u64) -> ServiceEntryItem {
    ServiceEntryItem {
        unit: SharedString::from(s.unit.as_str()),
        policy: SharedString::from(s.policy.as_str()),
        effective_target: SharedString::from(s.effective_target.as_str()),
        active_state: SharedString::from(if s.active_state.is_empty() {
            "unknown"
        } else {
            s.active_state.as_str()
        }),
        active_route: SharedString::from(if s.active_route.is_empty() {
            "block"
        } else {
            s.active_route.as_str()
        }),
        needs_restart: s.needs_restart,
        dropin_present: s.dropin_present,
        profile_missing: s.profile_missing,
        allowed_attempts: clamp_i32(s.allowed_attempts),
        blocked_attempts: clamp_i32(s.blocked_attempts),
        last_seen_text: SharedString::from(fmt_relative_epoch(s.last_seen, now_epoch)),
        last_dest: SharedString::from(s.last_dest.as_str()),
        last_proto: SharedString::from(s.last_proto.as_str()),
        last_verdict: SharedString::from(s.last_verdict.as_str()),
        source: SharedString::from(if s.source.is_empty() {
            "ebpf"
        } else {
            s.source.as_str()
        }),
    }
}

fn critical_info_to_item(
    c: &SystemCriticalServiceInfo,
    now_epoch: u64,
) -> SystemCriticalServiceItem {
    SystemCriticalServiceItem {
        unit: SharedString::from(c.unit.as_str()),
        label: SharedString::from(if c.label.is_empty() {
            SYSTEM_CRITICAL_LABEL
        } else {
            c.label.as_str()
        }),
        active_state: SharedString::from(if c.active_state.is_empty() {
            "unknown"
        } else {
            c.active_state.as_str()
        }),
        allowed_attempts: clamp_i32(c.allowed_attempts),
        blocked_attempts: clamp_i32(c.blocked_attempts),
        last_seen_text: SharedString::from(fmt_relative_epoch(c.last_seen, now_epoch)),
        last_dest: SharedString::from(c.last_dest.as_str()),
        last_proto: SharedString::from(c.last_proto.as_str()),
    }
}

pub fn build_service_items(
    st: &ControllerState,
    now_epoch: u64,
) -> (
    Vec<ServiceEntryItem>,
    Vec<SystemCriticalServiceItem>,
    usize,
    usize,
) {
    let Some(ref snap) = st.services else {
        return (Vec::new(), Vec::new(), 0, 0);
    };

    let total = snap.services.len();
    let needs_restart_count = snap.services.iter().filter(|s| s.needs_restart).count();
    let query = st.services_search.trim().to_ascii_lowercase();

    let mut svc_items = Vec::new();
    for s in &snap.services {
        if !query.is_empty()
            && !s.unit.to_ascii_lowercase().contains(&query)
            && !s.policy.to_ascii_lowercase().contains(&query)
            && !s.effective_target.to_ascii_lowercase().contains(&query)
            && !s.last_dest.to_ascii_lowercase().contains(&query)
        {
            continue;
        }
        match st.services_filter {
            1 if s.policy == "block" && !s.dropin_present && !s.source.contains("config") => {
                continue;
            }
            2 if s.allowed_attempts == 0 && s.blocked_attempts == 0 => continue,
            3 if s.effective_target != "block" && s.blocked_attempts == 0 => continue,
            4 if !s.needs_restart => continue,
            _ => {}
        }
        svc_items.push(service_info_to_item(s, now_epoch));
    }

    let crit_items = snap
        .system_critical
        .iter()
        .map(|c| critical_info_to_item(c, now_epoch))
        .collect();

    (svc_items, crit_items, total, needs_restart_count)
}

pub fn sync_services_to_ui(ui: &AppWindow, st: &ControllerState) {
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if let Some(ref snap) = st.services {
        ui.set_ebpf_active(snap.ebpf_active);
        ui.set_ebpf_error(SharedString::from(snap.ebpf_error.as_deref().unwrap_or("")));
        ui.set_system_critical_label(SharedString::from(
            if snap.system_critical_label.is_empty() {
                SYSTEM_CRITICAL_LABEL
            } else {
                snap.system_critical_label.as_str()
            },
        ));
        ui.set_external_observed_count(clamp_i32(snap.external_observed_count));
        ui.set_services_error(SharedString::from(
            snap.services_error.as_deref().unwrap_or(""),
        ));
        let (svc_items, crit_items, total, needs_restart_count) =
            build_service_items(st, now_epoch);
        ui.set_services_filter_mode(st.services_filter);
        ui.set_total_services_count(total as i32);
        ui.set_services_needs_restart_count(needs_restart_count as i32);
        update_model_in_place(
            ui.get_service_entries(),
            svc_items,
            |a, b| a.unit == b.unit,
            |m| ui.set_service_entries(m),
        );
        ui.set_system_critical_services(ModelRc::from(Rc::new(VecModel::from(crit_items))));
    } else {
        ui.set_services_filter_mode(st.services_filter);
        ui.set_ebpf_active(false);
        ui.set_ebpf_error(SharedString::from(""));
        ui.set_system_critical_label(SharedString::from(SYSTEM_CRITICAL_LABEL));
        ui.set_external_observed_count(0);
        ui.set_services_error(SharedString::from(""));
        ui.set_total_services_count(0);
        ui.set_services_needs_restart_count(0);
        ui.set_service_entries(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));
        ui.set_system_critical_services(ModelRc::from(Rc::new(VecModel::from(Vec::new()))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_services_snapshot() -> ServicesSnapshot {
        ServicesSnapshot {
            ok: true,
            ebpf_active: true,
            ebpf_error: None,
            system_critical_label: SYSTEM_CRITICAL_LABEL.to_owned(),
            effective_global: "us_ca".to_owned(),
            services: vec![
                ServicePolicyInfo {
                    unit: "reflector.service".to_owned(),
                    policy: "global".to_owned(),
                    effective_target: "us_ca".to_owned(),
                    active_state: "active".to_owned(),
                    active_route: "direct".to_owned(),
                    needs_restart: true,
                    dropin_present: true,
                    allowed_attempts: 4,
                    blocked_attempts: 1,
                    last_seen: 990,
                    last_dest: "203.0.113.10:443".to_owned(),
                    last_proto: "tcp4".to_owned(),
                    last_verdict: "allowed".to_owned(),
                    source: "config+ebpf".to_owned(),
                    ..Default::default()
                },
                ServicePolicyInfo {
                    unit: "unknown-agent.service".to_owned(),
                    policy: "block".to_owned(),
                    effective_target: "block".to_owned(),
                    active_state: "active".to_owned(),
                    active_route: "block".to_owned(),
                    needs_restart: false,
                    dropin_present: false,
                    allowed_attempts: 0,
                    blocked_attempts: 7,
                    last_seen: 950,
                    last_dest: "198.51.100.2:80".to_owned(),
                    last_proto: "tcp4".to_owned(),
                    last_verdict: "blocked".to_owned(),
                    source: "ebpf".to_owned(),
                    ..Default::default()
                },
                ServicePolicyInfo {
                    unit: "caddy.service".to_owned(),
                    policy: "direct".to_owned(),
                    effective_target: "direct".to_owned(),
                    active_state: "inactive".to_owned(),
                    active_route: "block".to_owned(),
                    needs_restart: false,
                    dropin_present: true,
                    allowed_attempts: 0,
                    blocked_attempts: 0,
                    source: "config".to_owned(),
                    ..Default::default()
                },
            ],
            system_critical: vec![SystemCriticalServiceInfo {
                unit: "NetworkManager.service".to_owned(),
                label: SYSTEM_CRITICAL_LABEL.to_owned(),
                active_state: "active".to_owned(),
                allowed_attempts: 12,
                last_seen: 999,
                ..Default::default()
            }],
            external_observed_count: 1,
            ..Default::default()
        }
    }

    #[test]
    fn service_filters_and_needs_restart_counts_work() {
        let mut st = ControllerState {
            services: Some(sample_services_snapshot()),
            ..Default::default()
        };

        let (all, crit, total, restart_cnt) = build_service_items(&st, 1000);
        assert_eq!(total, 3);
        assert_eq!(restart_cnt, 1);
        assert_eq!(all.len(), 3);
        assert_eq!(crit.len(), 1);
        assert_eq!(crit[0].label.as_str(), SYSTEM_CRITICAL_LABEL);
        assert_eq!(all[0].last_seen_text.as_str(), "10s ago");

        // Filter 1: Configured (reflector + caddy, not unconfigured ebpf-only unknown-agent)
        st.services_filter = 1;
        let (cfg, _, _, _) = build_service_items(&st, 1000);
        assert_eq!(cfg.len(), 2);

        // Filter 4: Needs Restart (only reflector)
        st.services_filter = 4;
        let (rst, _, _, _) = build_service_items(&st, 1000);
        assert_eq!(rst.len(), 1);
        assert_eq!(rst[0].unit.as_str(), "reflector.service");

        // Filter 3: Blocked (reflector has blocked_attempts=1; unknown-agent has target=block)
        st.services_filter = 3;
        let (blk, _, _, _) = build_service_items(&st, 1000);
        assert_eq!(blk.len(), 2);

        // Search query
        st.services_filter = 0;
        st.services_search = "198.51.100".to_owned();
        let (srch, _, total_kept, _) = build_service_items(&st, 1000);
        assert_eq!(total_kept, 3);
        assert_eq!(srch.len(), 1);
        assert_eq!(srch[0].unit.as_str(), "unknown-agent.service");
    }
}
