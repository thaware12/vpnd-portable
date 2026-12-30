#![forbid(unsafe_code)]

use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, MenuItem, RadioGroup, RadioItem, StandardItem, SubMenu};
use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use vpnd_core::{
    AdminError, BlockedServiceEvent, DetailsBody, MasterSnapshot, MasterStateKind, ServiceClass,
    StatusResponse, VpndAdmin, VpndClient, classify_service_unit, is_trusted_system_bin,
    read_master_snapshot, read_notify_blocked_services_setting, resolve_existing_system_bin,
    validate_service_unit_name,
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
    notify_blocked_services: bool,
    recent_blocked_services: Vec<BlockedServiceEvent>,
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
        MasterStateKind::NotActivated => {
            return (
                "network-wireless-offline-symbolic".to_owned(),
                "VPN System: Not Activated (open vpnd Manager to activate)".to_owned(),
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

fn build_tray_snapshot_with_notify_override(
    master: MasterSnapshot,
    status: Result<StatusResponse, String>,
    details: Option<&DetailsBody>,
    manager_bin: Option<PathBuf>,
    master_busy: bool,
    last_master_notice: Option<String>,
    notify_override: Option<bool>,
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
                notify_blocked_services: notify_override.unwrap_or(st.notify_blocked_services),
                recent_blocked_services: st.recent_blocked_services,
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
            notify_blocked_services: notify_override.unwrap_or(false),
            recent_blocked_services: Vec::new(),
            icon_name,
            tooltip_body,
            manager_bin,
            master_busy,
            last_master_notice,
        },
    }
}

#[cfg(test)]
fn build_tray_snapshot(
    master: MasterSnapshot,
    status: Result<StatusResponse, String>,
    details: Option<&DetailsBody>,
    manager_bin: Option<PathBuf>,
    master_busy: bool,
    last_master_notice: Option<String>,
) -> TraySnapshot {
    build_tray_snapshot_with_notify_override(
        master,
        status,
        details,
        manager_bin,
        master_busy,
        last_master_notice,
        None,
    )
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
    let notify_override = read_notify_blocked_services_setting();
    build_tray_snapshot_with_notify_override(
        master,
        status,
        details_body,
        manager_bin,
        master_busy,
        last_master_notice,
        notify_override,
    )
}

fn discover_manager_binary() -> Option<PathBuf> {
    resolve_existing_system_bin("vpnd-manager")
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

fn build_systemd_run_manager_cmd(
    systemd_run: &Path,
    bin: &Path,
    envs: &[(&str, String)],
    extra_args: &[&str],
) -> Command {
    let mut cmd = Command::new(systemd_run);
    cmd.args(["--user", "--collect", "--quiet"]);
    for (k, v) in envs {
        cmd.arg("-E").arg(format!("{k}={v}"));
    }
    cmd.arg("--").arg(bin);
    cmd.args(extra_args);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn launch_manager_binary(bin: &Path, extra_args: &[&str]) {
    let envs: Vec<(&str, String)> = MANAGER_FORWARD_ENV
        .iter()
        .filter_map(|&k| env::var(k).ok().filter(|v| !v.is_empty()).map(|v| (k, v)))
        .collect();
    let systemd_run = Path::new("/usr/bin/systemd-run");
    if is_trusted_system_bin(systemd_run)
        && let Ok(status) =
            build_systemd_run_manager_cmd(systemd_run, bin, &envs, extra_args).status()
        && status.success()
    {
        return;
    }
    let _ = Command::new(bin)
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

const BLOCKED_UNIT_COOLDOWN: Duration = Duration::from_secs(600);
const BLOCKED_CLEARED_ANTIFLAP: Duration = Duration::from_secs(30);
const BLOCKED_BURST_WINDOW: Duration = Duration::from_secs(60);
const BLOCKED_BURST_MAX: usize = 3;
const NOTIFY_BODY: &str = "Open Services in vpnd-manager to allow Direct or keep Blocked.";
const NOTIFY_ACTION_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const NOTIFY_PLAIN_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ACTIVE_NOTIFY_WAITERS: usize = 4;

static ACTIVE_NOTIFY_WAITERS: AtomicUsize = AtomicUsize::new(0);

struct WaiterSlotGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for WaiterSlotGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_waiter_slot(counter: &AtomicUsize, cap: usize) -> Option<WaiterSlotGuard<'_>> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= cap {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(WaiterSlotGuard { counter }),
            Err(actual) => cur = actual,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotifyOutcome {
    Activated,
    Closed,
    TimedOutReaped,
    FallbackPlainSent,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NotifiedAlertState {
    last_notified_at: Instant,
    last_seq: u64,
    last_count: u64,
    last_seen: u64,
    cleared_since_notify: bool,
}

#[derive(Debug)]
struct BlockedAlertTracker {
    unit_cooldown: Duration,
    cleared_antiflap: Duration,
    burst_window: Duration,
    burst_max: usize,
    notified: HashMap<String, NotifiedAlertState>,
    burst_timestamps: VecDeque<Instant>,
}

impl Default for BlockedAlertTracker {
    fn default() -> Self {
        Self {
            unit_cooldown: BLOCKED_UNIT_COOLDOWN,
            cleared_antiflap: BLOCKED_CLEARED_ANTIFLAP,
            burst_window: BLOCKED_BURST_WINDOW,
            burst_max: BLOCKED_BURST_MAX,
            notified: HashMap::new(),
            burst_timestamps: VecDeque::new(),
        }
    }
}

fn is_transient_selftest_unit(unit: &str) -> bool {
    let lower = unit.trim().to_ascii_lowercase();
    lower.starts_with("vpn-selftest")
        || lower.starts_with("vpnd-selftest")
        || lower.starts_with("selftest-")
}

fn is_alertable_unit_name(unit: &str) -> bool {
    let Ok(norm) = validate_service_unit_name(unit) else {
        return false;
    };
    if is_transient_selftest_unit(&norm) {
        return false;
    }
    classify_service_unit(&norm) == ServiceClass::Controllable
}

impl BlockedAlertTracker {
    fn evaluate(&mut self, snapshot: &TraySnapshot, now: Instant) -> Vec<BlockedServiceEvent> {
        if snapshot.master.kind != MasterStateKind::On
            || !snapshot.daemon_online
            || !snapshot.notify_blocked_services
        {
            return Vec::new();
        }

        let current_units: HashSet<&str> = snapshot
            .recent_blocked_services
            .iter()
            .map(|ev| ev.unit.as_str())
            .collect();
        for (unit, rec) in &mut self.notified {
            if !current_units.contains(unit.as_str()) {
                rec.cleared_since_notify = true;
            }
        }

        while let Some(&front) = self.burst_timestamps.front() {
            if now.saturating_duration_since(front) >= self.burst_window {
                self.burst_timestamps.pop_front();
            } else {
                break;
            }
        }

        let mut candidates: Vec<BlockedServiceEvent> = snapshot
            .recent_blocked_services
            .iter()
            .filter(|ev| ev.count > 0 && is_alertable_unit_name(&ev.unit))
            .cloned()
            .collect();
        candidates.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.unit.cmp(&b.unit)));

        let mut emitted = Vec::new();
        for ev in candidates {
            if self.burst_timestamps.len() >= self.burst_max {
                break;
            }
            if let Some(prev) = self.notified.get(&ev.unit) {
                let elapsed = now.saturating_duration_since(prev.last_notified_at);
                if prev.cleared_since_notify {
                    let has_newer = ev.seq > prev.last_seq || ev.last_seen > prev.last_seen;
                    if !has_newer || elapsed < self.cleared_antiflap {
                        continue;
                    }
                } else {
                    let has_new_attempt = ev.count > prev.last_count
                        || ev.last_seen > prev.last_seen
                        || ev.seq > prev.last_seq;
                    if !has_new_attempt || elapsed < self.unit_cooldown {
                        continue;
                    }
                }
            }

            self.burst_timestamps.push_back(now);
            self.notified.insert(
                ev.unit.clone(),
                NotifiedAlertState {
                    last_notified_at: now,
                    last_seq: ev.seq,
                    last_count: ev.count,
                    last_seen: ev.last_seen,
                    cleared_since_notify: false,
                },
            );
            emitted.push(ev);
        }
        emitted
    }
}

fn build_notify_send_action_cmd(notify_bin: &Path, title: &str, body: &str) -> Command {
    let mut cmd = Command::new(notify_bin);
    cmd.args([
        "-a",
        "vpnd",
        "-u",
        "normal",
        "-i",
        "dialog-warning-symbolic",
        "-t",
        "12000",
        "-A",
        "default=Open Services",
        title,
        body,
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd
}

fn build_notify_send_plain_cmd(notify_bin: &Path, title: &str, body: &str) -> Command {
    let mut cmd = Command::new(notify_bin);
    cmd.args([
        "-a",
        "vpnd",
        "-u",
        "normal",
        "-i",
        "dialog-warning-symbolic",
        "-t",
        "12000",
        title,
        body,
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn wait_and_reap_child(
    mut child: Child,
    timeout: Duration,
    read_stdout: bool,
) -> (Option<ExitStatus>, String) {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                if read_stdout && let Some(stdout) = child.stdout.take() {
                    let _ = stdout.take(256).read_to_string(&mut out);
                }
                return (Some(status), out);
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (None, String::new());
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return (None, String::new());
            }
        }
    }
}

fn execute_notify_with_fallback(
    notify_bin: &Path,
    title: &str,
    body: &str,
    action_timeout: Duration,
    plain_timeout: Duration,
    on_activate: impl FnOnce(),
) -> NotifyOutcome {
    let Ok(child) = build_notify_send_action_cmd(notify_bin, title, body).spawn() else {
        return NotifyOutcome::Failed;
    };
    let (status_opt, stdout_str) = wait_and_reap_child(child, action_timeout, true);
    match status_opt {
        Some(status) if status.success() => {
            if !stdout_str.trim().is_empty() {
                on_activate();
                NotifyOutcome::Activated
            } else {
                NotifyOutcome::Closed
            }
        }
        None => NotifyOutcome::TimedOutReaped,
        Some(_) => {
            let Ok(plain_child) = build_notify_send_plain_cmd(notify_bin, title, body).spawn()
            else {
                return NotifyOutcome::Failed;
            };
            let (plain_status, _) = wait_and_reap_child(plain_child, plain_timeout, false);
            if plain_status.is_some_and(|s| s.success()) {
                NotifyOutcome::FallbackPlainSent
            } else {
                NotifyOutcome::Failed
            }
        }
    }
}

fn spawn_blocked_service_notification(event: BlockedServiceEvent) {
    let Some(notify_bin) = resolve_existing_system_bin("notify-send") else {
        return;
    };
    let Some(slot) = try_acquire_waiter_slot(&ACTIVE_NOTIFY_WAITERS, MAX_ACTIVE_NOTIFY_WAITERS)
    else {
        return;
    };
    let title = format!("vpnd blocked {}", event.unit);
    std::thread::spawn(move || {
        let _guard = slot;
        let _ = execute_notify_with_fallback(
            &notify_bin,
            &title,
            NOTIFY_BODY,
            NOTIFY_ACTION_WAIT_TIMEOUT,
            NOTIFY_PLAIN_WAIT_TIMEOUT,
            || {
                if let Some(bin) = discover_manager_binary() {
                    launch_manager_binary(&bin, &["--tab", "services"]);
                }
            },
        );
    });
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
            MasterStateKind::NotActivated => {
                items.push(
                    StandardItem {
                        label: "Status: Not Activated — open vpnd Manager to activate".to_owned(),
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
                        std::thread::spawn(move || launch_manager_binary(&bin, &[]));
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
                MasterStateKind::NotActivated => "Status: Not Activated (Open Manager)".to_owned(),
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
    let initial_for_alerts = initial.clone();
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
    let mut alert_tracker = BlockedAlertTracker::default();

    for ev in alert_tracker.evaluate(&initial_for_alerts, Instant::now()) {
        spawn_blocked_service_notification(ev);
    }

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
        for ev in alert_tracker.evaluate(&next, Instant::now()) {
            spawn_blocked_service_notification(ev);
        }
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
            notify_blocked_services: true,
            recent_blocked_services: Vec::new(),
            last_blocked_event: None,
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
        use vpnd_core::{
            InstallPrefix, ordered_prefixes_for, resolve_existing_system_bin_with_prefix,
        };

        let dir = env::temp_dir().join(format!("vpnd-tray-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake_mgr = dir.join("vpnd-manager");
        std::fs::write(&fake_mgr, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = std::fs::metadata(&fake_mgr).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_mgr, perms).unwrap();

        // User-owned paths outside root-owned `/usr/bin` and `/usr/local/bin` must be rejected.
        assert!(!is_trusted_system_bin(&fake_mgr));
        assert_eq!(
            ordered_prefixes_for(Some(InstallPrefix::Usr)),
            [InstallPrefix::Usr, InstallPrefix::UsrLocal]
        );
        assert_eq!(
            resolve_existing_system_bin_with_prefix("../vpnd-manager", Some(InstallPrefix::Usr)),
            None
        );

        let opts = parse_cli(["--measure-startup".to_owned(), "--version".to_owned()]);
        assert!(opts.measure_startup);
        assert!(opts.show_version);
        assert!(!opts.show_help);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_alert_snapshot(
        kind: MasterStateKind,
        daemon_online: bool,
        notify_enabled: bool,
        events: Vec<BlockedServiceEvent>,
    ) -> TraySnapshot {
        let mut snap = build_tray_snapshot_with_notify_override(
            MasterSnapshot {
                kind,
                ..Default::default()
            },
            if daemon_online {
                Ok(sample_status("m0", "m0"))
            } else {
                Err("offline".to_owned())
            },
            None,
            Some(PathBuf::from("/usr/bin/vpnd-manager")),
            false,
            None,
            Some(notify_enabled),
        );
        snap.recent_blocked_services = events;
        snap
    }

    fn ev(unit: &str, seq: u64, seen: u64, count: u64) -> BlockedServiceEvent {
        BlockedServiceEvent {
            unit: unit.to_owned(),
            seq,
            first_seen: seen,
            last_seen: seen,
            count,
        }
    }

    #[test]
    fn blocked_alert_tracker_filters_deduplicates_and_caps_bursts() {
        let t0 = Instant::now();
        let mut tracker = BlockedAlertTracker::default();

        // Suppressed when Master OFF / NotActivated / Degraded / daemon offline / muted
        for (kind, online, notify) in [
            (MasterStateKind::OffBypass, true, true),
            (MasterStateKind::NotActivated, false, true),
            (MasterStateKind::Degraded, true, true),
            (MasterStateKind::On, false, true),
            (MasterStateKind::On, true, false),
        ] {
            let snap =
                make_alert_snapshot(kind, online, notify, vec![ev("immich.service", 1, 100, 1)]);
            assert!(tracker.evaluate(&snap, t0).is_empty());
        }

        // Filters out System Critical, ExternalSeparated, vpnd internal, and selftest units
        let filtered_snap = make_alert_snapshot(
            MasterStateKind::On,
            true,
            true,
            vec![
                ev("NetworkManager.service", 1, 100, 1),
                ev("systemd-resolved.service", 2, 100, 1),
                ev("docker.service", 3, 100, 1),
                ev("containerd.service", 4, 100, 1),
                ev("podman.service", 5, 100, 1),
                ev("tailscaled.service", 6, 100, 1),
                ev("netbird.service", 7, 100, 1),
                ev("vpn-selftest-1.service", 8, 100, 1),
                ev("vpnd-selftest-host-9.service", 9, 100, 1),
                ev("selftest-svc-1.service", 10, 100, 1),
                ev("vpnd-direct-kitty.service", 11, 100, 1),
            ],
        );
        assert!(tracker.evaluate(&filtered_snap, t0).is_empty());

        // Deduplicates retrying daemon within cooldown
        let snap1 = make_alert_snapshot(
            MasterStateKind::On,
            true,
            true,
            vec![ev("immich.service", 8, 100, 1)],
        );
        let first = tracker.evaluate(&snap1, t0);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].unit, "immich.service");

        let retry_snap = make_alert_snapshot(
            MasterStateKind::On,
            true,
            true,
            vec![ev("immich.service", 12, 105, 5)],
        );
        assert!(
            tracker
                .evaluate(&retry_snap, t0 + Duration::from_secs(5))
                .is_empty()
        );
        assert!(
            tracker
                .evaluate(&retry_snap, t0 + Duration::from_secs(300))
                .is_empty()
        );

        // After cooldown expires AND a newer attempt occurred, allows one more alert
        let later_retry = make_alert_snapshot(
            MasterStateKind::On,
            true,
            true,
            vec![ev("immich.service", 13, 800, 6)],
        );
        let after_cd = tracker.evaluate(&later_retry, t0 + Duration::from_secs(601));
        assert_eq!(after_cd.len(), 1);

        // No extra alert after cooldown if count/last_seen/seq did not advance
        assert!(
            tracker
                .evaluate(&later_retry, t0 + Duration::from_secs(1300))
                .is_empty()
        );

        // Clearing (configured) then reappearing later re-alerts cleanly after antiflap
        let cleared = make_alert_snapshot(MasterStateKind::On, true, true, vec![]);
        assert!(
            tracker
                .evaluate(&cleared, t0 + Duration::from_secs(1305))
                .is_empty()
        );
        let reappeared = make_alert_snapshot(
            MasterStateKind::On,
            true,
            true,
            vec![ev("immich.service", 14, 1340, 7)],
        );
        assert_eq!(
            tracker
                .evaluate(&reappeared, t0 + Duration::from_secs(1340))
                .len(),
            1
        );

        // Burst cap: max 3 alerts per 60s window across distinct new units
        let t_burst = t0 + Duration::from_secs(2000);
        let burst_snap = make_alert_snapshot(
            MasterStateKind::On,
            true,
            true,
            vec![
                ev("svc-a.service", 20, 2000, 1),
                ev("svc-b.service", 21, 2000, 1),
                ev("svc-c.service", 22, 2000, 1),
                ev("svc-d.service", 23, 2000, 1),
                ev("svc-e.service", 24, 2000, 1),
            ],
        );
        let b1 = tracker.evaluate(&burst_snap, t_burst);
        assert_eq!(
            b1.iter().map(|e| e.unit.as_str()).collect::<Vec<_>>(),
            vec!["svc-a.service", "svc-b.service", "svc-c.service"]
        );
        // Remaining 2 stay suppressed within burst window, then fire once window opens
        assert!(
            tracker
                .evaluate(&burst_snap, t_burst + Duration::from_secs(10))
                .is_empty()
        );
        let b2 = tracker.evaluate(&burst_snap, t_burst + Duration::from_secs(61));
        assert_eq!(
            b2.iter().map(|e| e.unit.as_str()).collect::<Vec<_>>(),
            vec!["svc-d.service", "svc-e.service"]
        );
    }

    #[test]
    fn notify_commands_fallback_reaping_and_waiter_cap() {
        // 1) systemd-run launch arg forwarding for `--tab services`
        let cmd = build_systemd_run_manager_cmd(
            Path::new("/usr/bin/systemd-run"),
            Path::new("/usr/bin/vpnd-manager"),
            &[("DISPLAY", ":0".to_owned())],
            &["--tab", "services"],
        );
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args.windows(3)
                .find(|w| *w == ["/usr/bin/vpnd-manager", "--tab", "services"]),
            Some(
                [
                    "/usr/bin/vpnd-manager".to_owned(),
                    "--tab".to_owned(),
                    "services".to_owned()
                ]
                .as_slice()
            )
        );

        // 2) Bounded concurrent waiter slot cap + RAII release
        let counter = AtomicUsize::new(0);
        let g1 = try_acquire_waiter_slot(&counter, 2).unwrap();
        let g2 = try_acquire_waiter_slot(&counter, 2).unwrap();
        assert!(try_acquire_waiter_slot(&counter, 2).is_none());
        drop(g1);
        let g3 = try_acquire_waiter_slot(&counter, 2).unwrap();
        drop(g2);
        drop(g3);
        assert_eq!(counter.load(Ordering::SeqCst), 0);

        // 3) Mock notify-send scripts: action clicked, action unsupported fallback, and timeout reaping
        let dir = env::temp_dir().join(format!("vpnd-notify-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let make_script = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            let mut perms = std::fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).unwrap();
            p
        };

        // Case A: --action prints "default" -> Activated
        let s_act = make_script("act.sh", "#!/bin/sh\necho default\nexit 0\n");
        let mut activated = false;
        let out_a = execute_notify_with_fallback(
            &s_act,
            "vpnd blocked immich.service",
            NOTIFY_BODY,
            Duration::from_secs(2),
            Duration::from_secs(2),
            || activated = true,
        );
        assert_eq!(out_a, NotifyOutcome::Activated);
        assert!(activated);

        // Case B: --action exits 1 -> falls back cleanly to plain notify-send
        let fallback_flag = dir.join("plain-called");
        let s_fb = make_script(
            "fb.sh",
            &format!(
                "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"-A\" ]; then exit 1; fi\ndone\ntouch \"{}\"\nexit 0\n",
                fallback_flag.display()
            ),
        );
        let mut activated_b = false;
        let out_b = execute_notify_with_fallback(
            &s_fb,
            "vpnd blocked immich.service",
            NOTIFY_BODY,
            Duration::from_secs(2),
            Duration::from_secs(2),
            || activated_b = true,
        );
        assert_eq!(out_b, NotifyOutcome::FallbackPlainSent);
        assert!(!activated_b);
        assert!(fallback_flag.exists());

        // Case C: hanging --action gets killed and reaped cleanly at timeout
        let s_hang = make_script("hang.sh", "#!/bin/sh\nsleep 10\n");
        let out_c = execute_notify_with_fallback(
            &s_hang,
            "vpnd blocked immich.service",
            NOTIFY_BODY,
            Duration::from_millis(120),
            Duration::from_secs(1),
            || {},
        );
        assert_eq!(out_c, NotifyOutcome::TimedOutReaped);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
