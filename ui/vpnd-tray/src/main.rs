#![forbid(unsafe_code)]

use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, MenuItem, RadioGroup, RadioItem, StandardItem, SubMenu};
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use vpnd_core::{
    AdminError, DetailsBody, MasterSnapshot, MasterStateKind, StatusResponse, VpndAdmin,
    VpndClient, read_master_snapshot,
};

#[derive(Debug, Default, PartialEq, Eq)]
struct CliOpts {
    show_help: bool,
    show_version: bool,
    measure_startup: bool,
}

fn parse_cli<I>(args: I) -> CliOpts
where
    I: IntoIterator<Item = String>,
{
    let mut opts = CliOpts::default();
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => opts.show_help = true,
            "-V" | "--version" => opts.show_version = true,
            "--measure-startup" => opts.measure_startup = true,
            _ => {}
        }
    }
    opts
}

fn print_help() {
    println!(
        "vpnd-tray {}\n\
         Native StatusNotifierItem / DBusMenu tray applet for vpnd-portable\n\n\
         USAGE:\n\
           vpnd-tray [OPTIONS]\n\n\
         OPTIONS:\n\
           --measure-startup    Register with StatusNotifierWatcher, print startup latency, and exit\n\
           -h, --help           Print help\n\
           -V, --version        Print version",
        env!("CARGO_PKG_VERSION")
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TraySnapshot {
    master: MasterSnapshot,
    daemon_online: bool,
    daemon_error: Option<String>,
    firewall_ok: bool,
    firewall_error: Option<String>,
    direct_cgroups_ok: bool,
    missing_direct_units: Vec<String>,
    direct_cgroup_level: Option<u32>,
    global_enabled: bool,
    global_route: String,
    effective_global: String,
    follow_global: bool,
    always_open_picker: bool,
    profiles: Vec<String>,
    active_apps: Vec<(String, String)>,
    tunnels: Vec<String>,
    details_available: bool,
    icon_name: String,
    tooltip_body: String,
    manager_bin: Option<PathBuf>,
    master_busy: bool,
    last_master_notice: Option<String>,
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}

fn derive_icon_and_tooltip(
    master: &MasterSnapshot,
    status: &Result<StatusResponse, String>,
) -> (String, String) {
    match master.kind {
        MasterStateKind::Degraded | MasterStateKind::Transitioning | MasterStateKind::Untrusted => {
            let tag = match master.kind {
                MasterStateKind::Degraded => "DEGRADED",
                MasterStateKind::Transitioning => "TRANSITIONING",
                MasterStateKind::Untrusted => "UNTRUSTED",
                _ => "",
            };
            let reason = if master.reason.trim().is_empty() {
                "Fail-Closed"
            } else {
                master.reason.trim()
            };
            return (
                "dialog-warning-symbolic".to_owned(),
                format!("VPN Master {tag}: {reason}"),
            );
        }
        MasterStateKind::OffBypass => {
            return (
                "network-wireless-offline-symbolic".to_owned(),
                "VPN System: OFF (Bypass for New Launches)".to_owned(),
            );
        }
        MasterStateKind::On => {}
    }

    match status {
        Err(_) => (
            "dialog-warning-symbolic".to_owned(),
            "VPN Daemon Offline (Fail-Closed)".to_owned(),
        ),
        Ok(st) => {
            if !st.firewall_ok {
                let err = st
                    .firewall_error
                    .as_deref()
                    .unwrap_or("Firewall integrity failure");
                (
                    "dialog-warning-symbolic".to_owned(),
                    format!("Firewall Error: {err}"),
                )
            } else if !st.direct_cgroups_ok {
                (
                    "dialog-warning-symbolic".to_owned(),
                    format!(
                        "Direct Cgroup Degraded: {} Direct app(s) blocked",
                        st.missing_direct_units_count_fallback()
                    ),
                )
            } else if !master.pending_disabled_nics.is_empty() {
                (
                    "dialog-warning-symbolic".to_owned(),
                    format!(
                        "NIC Restore Pending: {}",
                        master.pending_disabled_nics.join(", ")
                    ),
                )
            } else {
                match st.effective_global.as_str() {
                    "direct" => (
                        "network-wired-symbolic".to_owned(),
                        "Global: Direct Internet (Firewall Active)".to_owned(),
                    ),
                    "offline" => (
                        "network-offline-symbolic".to_owned(),
                        "Global: No Internet (Blocked)".to_owned(),
                    ),
                    prof => (
                        "network-vpn-symbolic".to_owned(),
                        format!("Global: WireGuard ({prof}.conf)"),
                    ),
                }
            }
        }
    }
}

trait MissingCountExt {
    fn missing_direct_units_count_fallback(&self) -> usize;
}

impl MissingCountExt for StatusResponse {
    fn missing_direct_units_count_fallback(&self) -> usize {
        self.missing_direct_cgroups.len()
    }
}

fn format_tunnels(details: Option<&DetailsBody>) -> (bool, Vec<String>) {
    let Some(body) = details else {
        return (false, Vec::new());
    };
    let mut lines = Vec::with_capacity(body.tunnels.len());
    for (name, stats) in &body.tunnels {
        let age = stats
            .handshake_age_s
            .map(|s| format!("{s}s ago"))
            .unwrap_or_else(|| "no handshake".to_owned());
        let ns = stats.namespace.as_deref().unwrap_or("-");
        lines.push(format!(
            "{name} ({ns}): {age} | ↓{} ↑{}",
            fmt_bytes(stats.rx_bytes),
            fmt_bytes(stats.tx_bytes)
        ));
    }
    (true, lines)
}

fn fmt_bytes(n: u64) -> String {
    let mut v = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB"] {
        if v < 1024.0 {
            return format!("{v:.1} {unit}");
        }
        v /= 1024.0;
    }
    format!("{v:.1} TiB")
}

fn build_tray_snapshot(
    master: MasterSnapshot,
    status: Result<StatusResponse, String>,
    details: Option<&DetailsBody>,
    manager_bin: Option<PathBuf>,
    master_busy: bool,
    last_master_notice: Option<String>,
) -> TraySnapshot {
    let (icon_name, tooltip_body) = derive_icon_and_tooltip(&master, &status);
    let (details_available, tunnels) = format_tunnels(details);

    match status {
        Ok(st) => {
            let mut active_apps: Vec<(String, String)> = st
                .active_units
                .values()
                .map(|u| (u.app_id.clone(), u.route.clone()))
                .collect();
            active_apps.sort();

            let missing_direct_units: Vec<String> = st
                .missing_direct_cgroups
                .iter()
                .map(|m| {
                    m.unit
                        .clone()
                        .or_else(|| m.cgroup.clone())
                        .unwrap_or_else(|| "unknown".to_owned())
                })
                .collect();

            TraySnapshot {
                master,
                daemon_online: true,
                daemon_error: None,
                firewall_ok: st.firewall_ok,
                firewall_error: st.firewall_error,
                direct_cgroups_ok: st.direct_cgroups_ok,
                missing_direct_units,
                direct_cgroup_level: st.direct_cgroup_level,
                global_enabled: st.state.global_enabled,
                global_route: st.state.global_route,
                effective_global: st.effective_global,
                follow_global: st.state.follow_global,
                always_open_picker: st.state.always_open_picker,
                profiles: st.profiles,
                active_apps,
                tunnels,
                details_available,
                icon_name,
                tooltip_body,
                manager_bin,
                master_busy,
                last_master_notice,
            }
        }
        Err(err) => TraySnapshot {
            master,
            daemon_online: false,
            daemon_error: Some(err),
            firewall_ok: false,
            firewall_error: None,
            direct_cgroups_ok: true,
            missing_direct_units: Vec::new(),
            direct_cgroup_level: None,
            global_enabled: false,
            global_route: "offline".to_owned(),
            effective_global: "offline".to_owned(),
            follow_global: true,
            always_open_picker: false,
            profiles: Vec::new(),
            active_apps: Vec::new(),
            tunnels,
            details_available,
            icon_name,
            tooltip_body,
            manager_bin,
            master_busy,
            last_master_notice,
        },
    }
}

fn fetch_snapshot(
    client: &VpndClient,
    master_busy: bool,
    last_master_notice: Option<String>,
) -> TraySnapshot {
    let master = read_master_snapshot();
    let status = client.status().map_err(|e| e.to_string());
    let details_resp = if status.is_ok() {
        client.details().ok()
    } else {
        None
    };
    let details_body = details_resp.as_ref().and_then(|d| d.details.as_ref());
    let manager_bin = discover_manager_binary();
    build_tray_snapshot(
        master,
        status,
        details_body,
        manager_bin,
        master_busy,
        last_master_notice,
    )
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(m) => m.is_file() && (m.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

fn find_manager_binary_with(
    env_override: Option<&str>,
    sys_bin: &Path,
    sibling_bin: Option<&Path>,
    path_env: Option<&str>,
) -> Option<PathBuf> {
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    if is_executable_file(sys_bin) {
        return Some(sys_bin.to_path_buf());
    }
    if let Some(sib) = sibling_bin
        && is_executable_file(sib)
    {
        return Some(sib.to_path_buf());
    }
    if let Some(paths) = path_env {
        for dir in env::split_paths(paths) {
            let cand = dir.join("vpnd-manager");
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

fn discover_manager_binary() -> Option<PathBuf> {
    let env_bin = env::var("VPND_MANAGER_BIN").ok();
    let sibling = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("vpnd-manager")));
    let path_env = env::var("PATH").ok();
    find_manager_binary_with(
        env_bin.as_deref(),
        Path::new("/usr/local/bin/vpnd-manager"),
        sibling.as_deref(),
        path_env.as_deref(),
    )
}

const MANAGER_FORWARD_ENV: &[&str] = &[
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "HOME",
    "PATH",
];

fn build_systemd_run_manager_cmd(bin: &Path, envs: &[(&str, String)]) -> Command {
    let mut cmd = Command::new("systemd-run");
    cmd.args(["--user", "--collect", "--quiet"]);
    for (k, v) in envs {
        cmd.arg("-E").arg(format!("{k}={v}"));
    }
    cmd.arg("--").arg(bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn launch_manager_binary(bin: &Path) {
    let envs: Vec<(&str, String)> = MANAGER_FORWARD_ENV
        .iter()
        .filter_map(|&k| env::var(k).ok().filter(|v| !v.is_empty()).map(|v| (k, v)))
        .collect();
    if find_in_path("systemd-run").is_some()
        && let Ok(status) = build_systemd_run_manager_cmd(bin, &envs).status()
        && status.success()
    {
        return;
    }
    let _ = Command::new(bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_env = env::var_os("PATH")?;
    for dir in env::split_paths(&path_env) {
        let p = dir.join(name);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    None
}

enum RefreshMsg {
    PollNow,
    MasterFinished(Option<String>),
}

struct VpndTray {
    snapshot: TraySnapshot,
    client: VpndClient,
    wake_tx: mpsc::Sender<RefreshMsg>,
}

impl VpndTray {
    fn route_keys_and_labels(&self) -> (Vec<String>, Vec<String>, usize) {
        let mut keys = Vec::with_capacity(self.snapshot.profiles.len() + 2);
        let mut labels = Vec::with_capacity(self.snapshot.profiles.len() + 2);
        for p in &self.snapshot.profiles {
            keys.push(p.clone());
            labels.push(format!("{p}.conf"));
        }
        keys.push("direct".to_owned());
        labels.push("Direct Internet".to_owned());
        keys.push("offline".to_owned());
        labels.push("No Internet".to_owned());

        let selected = keys
            .iter()
            .position(|k| k == &self.snapshot.global_route)
            .unwrap_or(0);
        (keys, labels, selected)
    }

    fn trigger_master(&mut self, enable: bool) {
        if self.snapshot.master_busy {
            return;
        }
        self.snapshot.master_busy = true;
        self.snapshot.last_master_notice = None;
        let tx = self.wake_tx.clone();
        std::thread::spawn(move || {
            let notice = match VpndAdmin::default().set_master(enable) {
                Ok(res) if res.partial_nic_restore => {
                    Some("NIC restore incomplete — click Retry".to_owned())
                }
                Ok(_) => None,
                Err(AdminError::Rejected(msg)) => {
                    let line = msg
                        .lines()
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("Master command failed");
                    Some(truncate_chars(line.trim(), 96))
                }
                Err(err) => Some(truncate_chars(&err.to_string(), 96)),
            };
            let _ = tx.send(RefreshMsg::MasterFinished(notice));
        });
    }

    fn trigger_reload(&self) {
        let client = self.client.clone();
        let tx = self.wake_tx.clone();
        std::thread::spawn(move || {
            let _ = client.reload();
            let _ = tx.send(RefreshMsg::PollNow);
        });
    }
}

impl ksni::Tray for VpndTray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "vpnd-tray".to_owned()
    }

    fn title(&self) -> String {
        "VPN Controller".to_owned()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }

    fn status(&self) -> ksni::Status {
        ksni::Status::Active
    }

    fn icon_name(&self) -> String {
        self.snapshot.icon_name.clone()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            icon_name: self.snapshot.icon_name.clone(),
            icon_pixmap: Vec::new(),
            title: "VPN Controller".to_owned(),
            description: self.snapshot.tooltip_body.clone(),
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();
        let master_checked = self.snapshot.master.kind == MasterStateKind::On;
        let target_master_on = !master_checked;

        items.push(
            CheckmarkItem {
                label: if self.snapshot.master_busy {
                    "VPN System (Master): Switching...".to_owned()
                } else {
                    "VPN System (Master ON/OFF)".to_owned()
                },
                checked: master_checked,
                enabled: !self.snapshot.master_busy,
                activate: Box::new(move |this: &mut Self| {
                    this.trigger_master(target_master_on);
                }),
                ..Default::default()
            }
            .into(),
        );

        match self.snapshot.master.kind {
            MasterStateKind::Degraded
            | MasterStateKind::Transitioning
            | MasterStateKind::Untrusted => {
                let tag = match self.snapshot.master.kind {
                    MasterStateKind::Degraded => "DEGRADED",
                    MasterStateKind::Transitioning => "TRANSITION INTERRUPTED",
                    _ => "UNTRUSTED",
                };
                let reason = if self.snapshot.master.reason.trim().is_empty() {
                    "Fail-closed"
                } else {
                    self.snapshot.master.reason.trim()
                };
                items.push(
                    StandardItem {
                        label: format!("⚠ Master {tag}: {}", truncate_chars(reason, 70)),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            MasterStateKind::On | MasterStateKind::OffBypass => {}
        }

        if !self.snapshot.master.pending_disabled_nics.is_empty() {
            let preview: Vec<&str> = self
                .snapshot
                .master
                .pending_disabled_nics
                .iter()
                .take(4)
                .map(String::as_str)
                .collect();
            items.push(
                StandardItem {
                    label: format!("⚠ NIC Restore Pending: {}", preview.join(", ")),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            items.push(
                StandardItem {
                    label: "Retry NIC Restore (Master ON)".to_owned(),
                    enabled: !self.snapshot.master_busy,
                    activate: Box::new(|this: &mut Self| {
                        this.trigger_master(true);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        } else if let Some(notice) = &self.snapshot.last_master_notice {
            items.push(
                StandardItem {
                    label: format!("⚠ {notice}"),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        let mgr_installed = self.snapshot.manager_bin.is_some();
        items.push(
            StandardItem {
                label: if mgr_installed {
                    "Open vpnd Manager".to_owned()
                } else {
                    "Open vpnd Manager (Not Installed)".to_owned()
                },
                icon_name: "preferences-system-network-symbolic".to_owned(),
                enabled: mgr_installed,
                activate: Box::new(|this: &mut Self| {
                    if let Some(bin) = this.snapshot.manager_bin.clone() {
                        std::thread::spawn(move || launch_manager_binary(&bin));
                    }
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        if !self.snapshot.daemon_online {
            let status_lbl = match self.snapshot.master.kind {
                MasterStateKind::OffBypass => "Status: OFF (Bypass for New Launches)".to_owned(),
                MasterStateKind::Degraded => "Status: DEGRADED (Launches Blocked)".to_owned(),
                MasterStateKind::Transitioning => {
                    "Status: TRANSITIONING (Launches Blocked)".to_owned()
                }
                MasterStateKind::Untrusted => "Status: UNTRUSTED (Launches Blocked)".to_owned(),
                MasterStateKind::On => format!(
                    "Daemon Offline: {}",
                    self.snapshot
                        .daemon_error
                        .as_deref()
                        .unwrap_or("unreachable")
                ),
            };
            items.push(
                StandardItem {
                    label: status_lbl,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            return items;
        }

        let fw_tag = if self.snapshot.firewall_ok {
            "FW OK"
        } else {
            "FW ERROR"
        };
        let dcg_tag = if self.snapshot.direct_cgroups_ok {
            "Direct OK".to_owned()
        } else {
            format!(
                "Direct DEGRADED ({})",
                self.snapshot.missing_direct_units.len()
            )
        };
        items.push(
            StandardItem {
                label: format!(
                    "Global Route: {} ({fw_tag} · {dcg_tag})",
                    self.snapshot.effective_global
                ),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        for unit in self.snapshot.missing_direct_units.iter().take(5) {
            items.push(
                StandardItem {
                    label: format!("⚠ Direct Blocked: {unit}"),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        let cur_global_enabled = self.snapshot.global_enabled;
        items.push(
            CheckmarkItem {
                label: "Global VPN".to_owned(),
                checked: cur_global_enabled,
                activate: Box::new(move |this: &mut Self| {
                    let target = !cur_global_enabled;
                    if let Ok(st) = this.client.set_global_enabled(target) {
                        this.snapshot.global_enabled = st.global_enabled;
                    }
                    let _ = this.wake_tx.send(RefreshMsg::PollNow);
                }),
                ..Default::default()
            }
            .into(),
        );

        let (route_keys, route_labels, selected_idx) = self.route_keys_and_labels();
        let radio_options: Vec<RadioItem> = route_labels
            .into_iter()
            .map(|label| RadioItem {
                label,
                enabled: true,
                ..Default::default()
            })
            .collect();
        items.push(
            SubMenu {
                label: "Select Global Route".to_owned(),
                submenu: vec![
                    RadioGroup {
                        selected: selected_idx,
                        select: Box::new(move |this: &mut Self, idx| {
                            if let Some(route) = route_keys.get(idx) {
                                if let Ok(st) = this.client.set_global_route(route) {
                                    this.snapshot.global_route = st.global_route;
                                }
                                let _ = this.wake_tx.send(RefreshMsg::PollNow);
                            }
                        }),
                        options: radio_options,
                    }
                    .into(),
                ],
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        let cur_follow = self.snapshot.follow_global;
        items.push(
            CheckmarkItem {
                label: "Follow Global VPN".to_owned(),
                checked: cur_follow,
                activate: Box::new(move |this: &mut Self| {
                    let target = !cur_follow;
                    if let Ok(st) = this.client.set_follow_global(target) {
                        this.snapshot.follow_global = st.follow_global;
                        this.snapshot.always_open_picker = st.always_open_picker;
                    }
                    let _ = this.wake_tx.send(RefreshMsg::PollNow);
                }),
                ..Default::default()
            }
            .into(),
        );

        let cur_picker = self.snapshot.always_open_picker;
        items.push(
            CheckmarkItem {
                label: "Always Open Route List".to_owned(),
                enabled: !cur_follow,
                checked: cur_picker,
                activate: Box::new(move |this: &mut Self| {
                    let target = !cur_picker;
                    if let Ok(st) = this.client.set_always_open_picker(target) {
                        this.snapshot.always_open_picker = st.always_open_picker;
                    }
                    let _ = this.wake_tx.send(RefreshMsg::PollNow);
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        let app_children: Vec<MenuItem<Self>> = if self.snapshot.active_apps.is_empty() {
            vec![
                StandardItem {
                    label: "No active routed apps".to_owned(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            ]
        } else {
            self.snapshot
                .active_apps
                .iter()
                .map(|(app, route)| {
                    StandardItem {
                        label: format!("{app} → {route}"),
                        enabled: false,
                        ..Default::default()
                    }
                    .into()
                })
                .collect()
        };
        items.push(
            SubMenu {
                label: format!("Active Apps ({})", self.snapshot.active_apps.len()),
                submenu: app_children,
                ..Default::default()
            }
            .into(),
        );

        let mut det_children: Vec<MenuItem<Self>> = Vec::new();
        if self.snapshot.details_available {
            det_children.push(
                StandardItem {
                    label: format!(
                        "Master State: {}",
                        self.snapshot.master.raw_state.to_ascii_uppercase()
                    ),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            let fw_label = if self.snapshot.firewall_ok {
                let lvl = self
                    .snapshot
                    .direct_cgroup_level
                    .map(|l| l.to_string())
                    .unwrap_or_else(|| "?".to_owned());
                format!("Firewall: ACTIVE (lvl {lvl})")
            } else {
                "Firewall: ERROR".to_owned()
            };
            det_children.push(
                StandardItem {
                    label: fw_label,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            let dcg_det = if self.snapshot.direct_cgroups_ok {
                "OK".to_owned()
            } else {
                format!(
                    "DEGRADED ({} missing)",
                    self.snapshot.missing_direct_units.len()
                )
            };
            det_children.push(
                StandardItem {
                    label: format!("Direct Cgroups: {dcg_det}"),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            if !self.snapshot.master.pending_disabled_nics.is_empty() {
                det_children.push(
                    StandardItem {
                        label: format!(
                            "Pending NIC Restore: {}",
                            self.snapshot.master.pending_disabled_nics.join(", ")
                        ),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            for line in &self.snapshot.tunnels {
                det_children.push(
                    StandardItem {
                        label: line.clone(),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
        } else {
            det_children.push(
                StandardItem {
                    label: "Details unavailable".to_owned(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }
        items.push(
            SubMenu {
                label: "Connection Details".to_owned(),
                submenu: det_children,
                ..Default::default()
            }
            .into(),
        );

        items.push(
            StandardItem {
                label: "Reload Configs".to_owned(),
                activate: Box::new(|this: &mut Self| {
                    this.trigger_reload();
                }),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

fn main() {
    let opts = parse_cli(env::args().skip(1));
    if opts.show_help {
        print_help();
        return;
    }
    if opts.show_version {
        println!("vpnd-tray {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let start = Instant::now();
    let client = VpndClient::system();
    let initial = fetch_snapshot(&client, false, None);
    let (wake_tx, wake_rx) = mpsc::channel::<RefreshMsg>();

    let tray = VpndTray {
        snapshot: initial,
        client: client.clone(),
        wake_tx,
    };

    let handle = match tray.spawn() {
        Ok(h) => h,
        Err(err) => {
            eprintln!("vpnd-tray failed to register with StatusNotifierWatcher: {err}");
            std::process::exit(1);
        }
    };
    let startup_ms = start.elapsed().as_secs_f64() * 1000.0;

    if opts.measure_startup {
        println!("vpnd-tray startup_ms={startup_ms:.2}");
        std::thread::sleep(Duration::from_millis(150));
        handle.shutdown();
        return;
    }

    eprintln!(
        "vpnd-tray registered in {startup_ms:.2} ms (id=vpnd-tray, socket={})",
        client.socket_path().display()
    );

    let mut master_busy = false;
    let mut last_master_notice: Option<String> = None;

    loop {
        match wake_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(msg) => {
                match msg {
                    RefreshMsg::PollNow => {}
                    RefreshMsg::MasterFinished(notice) => {
                        master_busy = false;
                        last_master_notice = notice;
                    }
                }
                while let Ok(extra) = wake_rx.try_recv() {
                    if let RefreshMsg::MasterFinished(notice) = extra {
                        master_busy = false;
                        last_master_notice = notice;
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        let next = fetch_snapshot(&client, master_busy, last_master_notice.clone());
        handle.update(|state| {
            if state.snapshot != next {
                state.snapshot = next;
            }
        });
    }

    handle.shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksni::Tray;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use vpnd_core::{ActiveUnit, DaemonState, MissingDirectCgroup, TunnelStats};

    fn sample_status(eff: &str, route: &str) -> StatusResponse {
        let mut active_units = BTreeMap::new();
        active_units.insert(
            "vpnd-vpn-m0-kitty-1.service".to_owned(),
            ActiveUnit {
                app_id: "kitty".to_owned(),
                route: "m0".to_owned(),
                ns: Some("ns-m0-g1".to_owned()),
                dns_gen: None,
                cgroup: None,
            },
        );
        StatusResponse {
            ok: true,
            firewall_ok: true,
            firewall_error: None,
            direct_cgroups_ok: true,
            missing_direct_cgroups: Vec::new(),
            direct_cgroup_level: Some(2),
            state: DaemonState {
                global_enabled: eff != "direct",
                global_route: route.to_owned(),
                follow_global: true,
                always_open_picker: false,
                app_defaults: BTreeMap::new(),
            },
            profiles: vec!["m0".to_owned(), "warp1".to_owned()],
            current_namespaces: BTreeMap::new(),
            effective_global: eff.to_owned(),
            active_units,
            last_tamper_event: None,
            error: None,
        }
    }

    #[test]
    fn maps_icons_tooltips_and_master_states() {
        let m_on = MasterSnapshot::default();
        let (ico, tip) = derive_icon_and_tooltip(&m_on, &Ok(sample_status("m0", "m0")));
        assert_eq!(ico, "network-vpn-symbolic");
        assert!(tip.contains("m0.conf"));

        let (ico_dir, tip_dir) =
            derive_icon_and_tooltip(&m_on, &Ok(sample_status("direct", "direct")));
        assert_eq!(ico_dir, "network-wired-symbolic");
        assert!(tip_dir.contains("Direct Internet"));

        let (ico_off, _) = derive_icon_and_tooltip(&m_on, &Ok(sample_status("offline", "offline")));
        assert_eq!(ico_off, "network-offline-symbolic");

        let m_bypass = MasterSnapshot {
            kind: MasterStateKind::OffBypass,
            raw_state: "off".to_owned(),
            reason: "explicit bypass verified".to_owned(),
            bypass_exists: true,
            ..Default::default()
        };
        let (ico_byp, tip_byp) = derive_icon_and_tooltip(&m_bypass, &Err("offline".to_owned()));
        assert_eq!(ico_byp, "network-wireless-offline-symbolic");
        assert!(tip_byp.contains("Bypass"));

        let mut st_deg = sample_status("direct", "direct");
        st_deg.direct_cgroups_ok = false;
        st_deg.missing_direct_cgroups.push(MissingDirectCgroup {
            unit: Some("vpnd-direct-kitty-1.service".to_owned()),
            cgroup: None,
            reason: None,
        });
        let (ico_deg, tip_deg) = derive_icon_and_tooltip(&m_on, &Ok(st_deg));
        assert_eq!(ico_deg, "dialog-warning-symbolic");
        assert!(tip_deg.contains("Direct Cgroup Degraded"));

        let m_nics = MasterSnapshot {
            pending_disabled_nics: vec!["wlan0".to_owned()],
            ..Default::default()
        };
        let (ico_nic, tip_nic) = derive_icon_and_tooltip(&m_nics, &Ok(sample_status("m0", "m0")));
        assert_eq!(ico_nic, "dialog-warning-symbolic");
        assert!(tip_nic.contains("wlan0"));
    }

    #[test]
    fn builds_snapshot_radio_routes_and_tunnels() {
        let mut tunnels = BTreeMap::new();
        tunnels.insert(
            "m0".to_owned(),
            TunnelStats {
                namespace: Some("ns-m0-g1".to_owned()),
                handshake_age_s: Some(12),
                rx_bytes: 2048,
                tx_bytes: 1024,
                addresses: Vec::new(),
                dns: Vec::new(),
            },
        );
        let det = DetailsBody {
            firewall_active: true,
            firewall_error: None,
            direct_cgroups_ok: true,
            missing_direct_cgroups: Vec::new(),
            direct_cgroup_level: Some(2),
            resolv_mode: None,
            resolv_target: None,
            tunnels,
        };
        let snap = build_tray_snapshot(
            MasterSnapshot::default(),
            Ok(sample_status("warp1", "warp1")),
            Some(&det),
            Some(PathBuf::from("/usr/local/bin/vpnd-manager")),
            false,
            None,
        );
        assert!(snap.daemon_online);
        assert_eq!(
            snap.active_apps,
            vec![("kitty".to_owned(), "m0".to_owned())]
        );
        assert!(snap.details_available);
        assert_eq!(snap.tunnels.len(), 1);
        assert!(snap.tunnels[0].contains("m0 (ns-m0-g1): 12s ago | ↓2.0 KiB ↑1.0 KiB"));

        let (wake_tx, _wake_rx) = mpsc::channel();
        let tray = VpndTray {
            snapshot: snap,
            client: VpndClient::system(),
            wake_tx,
        };
        let (keys, labels, sel) = tray.route_keys_and_labels();
        assert_eq!(keys, vec!["m0", "warp1", "direct", "offline"]);
        assert_eq!(
            labels,
            vec!["m0.conf", "warp1.conf", "Direct Internet", "No Internet"]
        );
        assert_eq!(sel, 1);

        let menu = tray.menu();
        assert!(menu.len() >= 10);
    }

    #[test]
    fn discovers_manager_binary_and_parses_cli() {
        let dir = env::temp_dir().join(format!("vpnd-tray-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake_mgr = dir.join("vpnd-manager");
        std::fs::write(&fake_mgr, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = std::fs::metadata(&fake_mgr).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_mgr, perms).unwrap();

        let found = find_manager_binary_with(
            Some(fake_mgr.to_str().unwrap()),
            Path::new("/nonexistent/vpnd-manager"),
            None,
            None,
        );
        assert_eq!(found.as_deref(), Some(fake_mgr.as_path()));

        let via_path = find_manager_binary_with(
            None,
            Path::new("/nonexistent/vpnd-manager"),
            None,
            Some(dir.to_str().unwrap()),
        );
        assert_eq!(via_path.as_deref(), Some(fake_mgr.as_path()));

        let opts = parse_cli(["--measure-startup".to_owned(), "--version".to_owned()]);
        assert!(opts.measure_startup);
        assert!(opts.show_version);
        assert!(!opts.show_help);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
