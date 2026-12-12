use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, MenuItem, RadioGroup, RadioItem, StandardItem, SubMenu};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use vpnd_core::{DetailsBody, StatusResponse, VpndClient};

#[derive(Debug, Clone)]
struct TraySnapshot {
    icon_name: String,
    tooltip_body: String,
    status_line: String,
    profiles: Vec<String>,
    effective_global: String,
    active_apps: Vec<(String, String)>,
    tunnels: Vec<String>,
}

impl TraySnapshot {
    fn fetch(client: &VpndClient) -> Self {
        match client.status() {
            Ok(st) => Self::from_status(client, st),
            Err(err) => Self {
                icon_name: "dialog-warning-symbolic".to_owned(),
                tooltip_body: format!("VPN Daemon Offline ({err})"),
                status_line: "Daemon Offline (read-only fallback)".to_owned(),
                profiles: Vec::new(),
                effective_global: "offline".to_owned(),
                active_apps: Vec::new(),
                tunnels: Vec::new(),
            },
        }
    }

    fn from_status(client: &VpndClient, st: StatusResponse) -> Self {
        let icon_name = if !st.firewall_ok || !st.direct_cgroups_ok {
            "dialog-warning-symbolic"
        } else {
            match st.effective_global.as_str() {
                "direct" => "network-wired-symbolic",
                "offline" => "network-offline-symbolic",
                _ => "network-vpn-symbolic",
            }
        }
        .to_owned();

        let fw_tag = if st.firewall_ok { "FW OK" } else { "FW ERROR" };
        let dcg_tag = if st.direct_cgroups_ok {
            "Direct OK".to_owned()
        } else {
            format!("Direct DEGRADED ({})", st.missing_direct_cgroups.len())
        };

        let tooltip_body = match st.effective_global.as_str() {
            "direct" => format!("Global: Direct Internet ({fw_tag})"),
            "offline" => format!("Global: No Internet ({fw_tag})"),
            prof => format!("Global: WireGuard ({prof}.conf) · {fw_tag}"),
        };

        let status_line = format!("Global: {} ({fw_tag} · {dcg_tag})", st.effective_global);
        let active_apps = st
            .active_units
            .values()
            .map(|u| (u.app_id.clone(), u.route.clone()))
            .collect();

        let tunnels = match client.details() {
            Ok(det) => format_tunnels(det.details),
            Err(_) => Vec::new(),
        };

        Self {
            icon_name,
            tooltip_body,
            status_line,
            profiles: st.profiles,
            effective_global: st.effective_global,
            active_apps,
            tunnels,
        }
    }
}

fn format_tunnels(details: Option<DetailsBody>) -> Vec<String> {
    let Some(body) = details else {
        return Vec::new();
    };
    body.tunnels
        .into_iter()
        .map(|(name, stats)| {
            let age = stats
                .handshake_age_s
                .map(|s| format!("{s}s ago"))
                .unwrap_or_else(|| "no handshake".to_owned());
            let ns = stats.namespace.as_deref().unwrap_or("-");
            format!(
                "{name} ({ns}): {age} | ↓{} ↑{}",
                fmt_bytes(stats.rx_bytes),
                fmt_bytes(stats.tx_bytes)
            )
        })
        .collect()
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

struct VpndProtoTray {
    snapshot: TraySnapshot,
    demo_checked: bool,
    selected_route_idx: usize,
    quit_flag: Arc<AtomicBool>,
}

impl ksni::Tray for VpndProtoTray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "vpnd-tray-proto".to_owned()
    }

    fn title(&self) -> String {
        "vpnd Tray Prototype".to_owned()
    }

    fn icon_name(&self) -> String {
        self.snapshot.icon_name.clone()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            icon_name: self.snapshot.icon_name.clone(),
            icon_pixmap: Vec::new(),
            title: "vpnd Tray Prototype (ksni 0.3.8)".to_owned(),
            description: self.snapshot.tooltip_body.clone(),
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut route_labels = vec![
            format!("Effective: {}", self.snapshot.effective_global),
            "Direct Internet (proto)".to_owned(),
            "No Internet (proto)".to_owned(),
        ];
        for prof in &self.snapshot.profiles {
            route_labels.push(format!("{prof}.conf (read-only)"));
        }
        let radio_options = route_labels
            .into_iter()
            .map(|label| RadioItem {
                label,
                enabled: true,
                ..Default::default()
            })
            .collect();

        let active_children: Vec<MenuItem<Self>> = if self.snapshot.active_apps.is_empty() {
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

        let tunnel_children: Vec<MenuItem<Self>> = if self.snapshot.tunnels.is_empty() {
            vec![
                StandardItem {
                    label: "No active WireGuard namespaces".to_owned(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            ]
        } else {
            self.snapshot
                .tunnels
                .iter()
                .map(|line| {
                    StandardItem {
                        label: line.clone(),
                        enabled: false,
                        ..Default::default()
                    }
                    .into()
                })
                .collect()
        };

        vec![
            StandardItem {
                label: self.snapshot.status_line.clone(),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            CheckmarkItem {
                label: "Prototype Checkmark Toggle".to_owned(),
                checked: self.demo_checked,
                activate: Box::new(|this: &mut Self| {
                    this.demo_checked = !this.demo_checked;
                }),
                ..Default::default()
            }
            .into(),
            SubMenu {
                label: "Route Radio Preview".to_owned(),
                submenu: vec![
                    RadioGroup {
                        selected: self.selected_route_idx,
                        select: Box::new(|this: &mut Self, idx| {
                            this.selected_route_idx = idx;
                        }),
                        options: radio_options,
                    }
                    .into(),
                ],
                ..Default::default()
            }
            .into(),
            SubMenu {
                label: format!("Active Apps ({})", self.snapshot.active_apps.len()),
                submenu: active_children,
                ..Default::default()
            }
            .into(),
            SubMenu {
                label: "Tunnel Details (Read-Only)".to_owned(),
                submenu: tunnel_children,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Open Prototype Manager".to_owned(),
                icon_name: "preferences-system-network-symbolic".to_owned(),
                activate: Box::new(|_this: &mut Self| {
                    launch_manager();
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Quit Prototype Tray".to_owned(),
                icon_name: "application-exit-symbolic".to_owned(),
                activate: Box::new(|this: &mut Self| {
                    this.quit_flag.store(true, Ordering::SeqCst);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

fn launch_manager() {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("vpnd-manager")))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| std::path::PathBuf::from("vpnd-manager"));
    let _ = Command::new(exe).spawn();
}

fn main() {
    let start = Instant::now();
    let measure_startup = std::env::args().any(|a| a == "--measure-startup");

    let client = VpndClient::system();
    let initial = TraySnapshot::fetch(&client);
    let quit_flag = Arc::new(AtomicBool::new(false));

    let tray = VpndProtoTray {
        snapshot: initial,
        demo_checked: true,
        selected_route_idx: 0,
        quit_flag: Arc::clone(&quit_flag),
    };

    let handle = tray
        .spawn()
        .expect("failed to register vpnd-tray-proto with StatusNotifierWatcher");
    let startup_ms = start.elapsed().as_secs_f64() * 1000.0;

    if measure_startup {
        println!("vpnd-tray-proto startup_ms={startup_ms:.2}");
        std::thread::sleep(Duration::from_millis(150));
        handle.shutdown();
        return;
    }

    eprintln!(
        "vpnd-tray-proto registered in {startup_ms:.2} ms (id=vpnd-tray-proto, socket={})",
        client.socket_path().display()
    );

    let mut ticks = 0u64;
    while !quit_flag.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(250));
        ticks += 1;
        if ticks.is_multiple_of(12) {
            let next = TraySnapshot::fetch(&client);
            let _ = handle.update(|state| {
                state.snapshot = next;
            });
        }
    }
    handle.shutdown();
}
