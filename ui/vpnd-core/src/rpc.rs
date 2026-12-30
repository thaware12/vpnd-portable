use crate::config::{PortSpec, VpndConfig};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const DEFAULT_SOCKET_PATH: &str = "/run/vpnd/vpnd.sock";
pub const DEFAULT_PROFILES_META_PATH: &str = "/var/lib/vpnd/profiles-meta.json";
pub const DEFAULT_PRE_INSTALL_STATE_PATH: &str = "/var/lib/vpnd/pre-install-state";
pub const DEFAULT_NFTABLES_CONF_PATH: &str = "/etc/nftables.conf";
pub const DEFAULT_DISABLED_NICS_PATH: &str = "/run/vpnd/disabled-nics.json";
pub const DEFAULT_CFG_PATH: &str = "/etc/vpnd/config.json";
pub const DEFAULT_AUTOSTART_PATH: &str = "/etc/vpnd/autostart.json";
pub const DEFAULT_SERVICES_PATH: &str = "/etc/vpnd/services.json";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum RpcError {
    Io(std::io::Error),
    Json(serde_json::Error),
    DaemonError(String),
    ResponseTooLarge,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "Socket I/O error: {err}"),
            Self::Json(err) => write!(f, "JSON parse error: {err}"),
            Self::DaemonError(msg) => write!(f, "Daemon error: {msg}"),
            Self::ResponseTooLarge => write!(f, "Daemon RPC response exceeded 4 MiB guard"),
        }
    }
}

impl std::error::Error for RpcError {}

impl From<std::io::Error> for RpcError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for RpcError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct DaemonState {
    #[serde(default)]
    pub global_enabled: bool,
    #[serde(default)]
    pub global_route: String,
    #[serde(default)]
    pub follow_global: bool,
    #[serde(default)]
    pub always_open_picker: bool,
    #[serde(default)]
    pub app_defaults: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub struct ActiveUnit {
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub route: String,
    #[serde(default)]
    pub ns: Option<String>,
    #[serde(default)]
    pub dns_gen: Option<String>,
    #[serde(default)]
    pub cgroup: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub struct MissingDirectCgroup {
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub cgroup: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct BlockedServiceEvent {
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub first_seen: u64,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub count: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusResponse {
    pub ok: bool,
    #[serde(default)]
    pub firewall_ok: bool,
    #[serde(default)]
    pub firewall_error: Option<String>,
    #[serde(default)]
    pub direct_cgroups_ok: bool,
    #[serde(default)]
    pub missing_direct_cgroups: Vec<MissingDirectCgroup>,
    #[serde(default)]
    pub direct_cgroup_level: Option<u32>,
    #[serde(default)]
    pub state: DaemonState,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub current_namespaces: BTreeMap<String, String>,
    #[serde(default)]
    pub effective_global: String,
    #[serde(default)]
    pub active_units: BTreeMap<String, ActiveUnit>,
    #[serde(default)]
    pub last_tamper_event: Option<Value>,
    #[serde(default = "default_true")]
    pub notify_blocked_services: bool,
    #[serde(default)]
    pub recent_blocked_services: Vec<BlockedServiceEvent>,
    #[serde(default)]
    pub last_blocked_event: Option<BlockedServiceEvent>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateMutationResponse {
    pub ok: bool,
    #[serde(default)]
    pub state: DaemonState,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReloadResponse {
    pub ok: bool,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub current_namespaces: BTreeMap<String, String>,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub reconcile_issues: Vec<String>,
    #[serde(default)]
    pub firewall_level: Option<u32>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct EndpointAddr {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PeerMeta {
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub origin_host: String,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    #[serde(default)]
    pub has_preshared_key: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct TunnelStats {
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub handshake_age_s: Option<u64>,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
}

/// Strictly sanitized WireGuard profile metadata (never holds PrivateKey or PresharedKey).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProfileMeta {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub mtu: u32,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub has_private_key: bool,
    #[serde(default)]
    pub interface_public_key: Option<String>,
    #[serde(default)]
    pub has_preshared_key: bool,
    #[serde(default)]
    pub origin_host: String,
    #[serde(default)]
    pub endpoints_v4: Vec<EndpointAddr>,
    #[serde(default)]
    pub endpoints_v6: Vec<EndpointAddr>,
    #[serde(default)]
    pub peers: Vec<PeerMeta>,
    #[serde(default)]
    pub active_namespace: Option<String>,
    #[serde(default)]
    pub is_global_route: bool,
    #[serde(default)]
    pub tunnel: Option<TunnelStats>,
    #[serde(default)]
    pub file_mode: Option<String>,
    #[serde(default)]
    pub file_uid_ok: Option<bool>,
    #[serde(default)]
    pub endpoint_stale: bool,
    #[serde(default)]
    pub stale_reason: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProfilesSnapshot {
    pub ok: bool,
    #[serde(default)]
    pub profiles: Vec<ProfileMeta>,
    #[serde(default)]
    pub profile_errors: Vec<String>,
    #[serde(default)]
    pub pending_reload: bool,
    #[serde(default)]
    pub global_route: Option<String>,
    #[serde(default)]
    pub effective_global: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConfigSnapshot {
    pub ok: bool,
    #[serde(default)]
    pub config: VpndConfig,
    #[serde(default)]
    pub autostart: BTreeMap<String, String>,
    #[serde(default)]
    pub state: DaemonState,
    #[serde(default)]
    pub config_matches_running: bool,
    #[serde(default)]
    pub config_path: String,
    #[serde(default)]
    pub autostart_path: String,
    #[serde(default)]
    pub config_error: Option<String>,
    #[serde(default)]
    pub autostart_error: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DaemonDiag {
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub uptime_s: u64,
    #[serde(default)]
    pub systemd_version: Option<u32>,
    #[serde(default)]
    pub cgroup_v2_ok: bool,
    #[serde(default)]
    pub socket_path: String,
    #[serde(default)]
    pub sets_initialized: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MasterDiagState {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MasterDiag {
    #[serde(default)]
    pub master_state: MasterDiagState,
    #[serde(default)]
    pub bypass_exists: bool,
    #[serde(default)]
    pub pending_disabled_nics: Vec<String>,
    #[serde(default)]
    pub emergency_nic_scope: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FirewallSetsDiag {
    #[serde(default)]
    pub wg_endpoints_v4_count: usize,
    #[serde(default)]
    pub wg_endpoints_v6_count: usize,
    #[serde(default)]
    pub lo_tcp_ports: Vec<u16>,
    #[serde(default)]
    pub lo_udp_ports: Vec<u16>,
    #[serde(default)]
    pub lan_inbound_tcp_ports: Vec<PortSpec>,
    #[serde(default)]
    pub lan_inbound_udp_ports: Vec<PortSpec>,
    #[serde(default)]
    pub direct_cgroups_count: usize,
    #[serde(default)]
    pub direct_cgroups: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FirewallDiag {
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub direct_cgroup_level: Option<u32>,
    #[serde(default)]
    pub direct_cgroups_ok: bool,
    #[serde(default)]
    pub missing_direct_cgroups: Vec<MissingDirectCgroup>,
    #[serde(default)]
    pub sets: FirewallSetsDiag,
    #[serde(default)]
    pub last_tamper_event: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DnsDiag {
    #[serde(default)]
    pub resolv_mode: Option<String>,
    #[serde(default)]
    pub resolv_target: Option<String>,
    #[serde(default)]
    pub direct_dns: Vec<String>,
    #[serde(default)]
    pub dns_probe_cached_ok: bool,
    #[serde(default)]
    pub active_dns_generations: Vec<String>,
    #[serde(default)]
    pub nm_connectivity_managed: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OrphanNetns {
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub has_pids: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RuntimeDiag {
    #[serde(default)]
    pub active_units_count: usize,
    #[serde(default)]
    pub active_units: BTreeMap<String, ActiveUnit>,
    #[serde(default)]
    pub tunnels: BTreeMap<String, TunnelStats>,
    #[serde(default)]
    pub orphan_netns: Vec<OrphanNetns>,
    #[serde(default)]
    pub profile_errors: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DiagnosticsBody {
    #[serde(default)]
    pub daemon: DaemonDiag,
    #[serde(default)]
    pub master: MasterDiag,
    #[serde(default)]
    pub firewall: FirewallDiag,
    #[serde(default)]
    pub dns: DnsDiag,
    #[serde(default)]
    pub runtime: RuntimeDiag,
    #[serde(default)]
    pub recent_logs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DiagnosticsSnapshot {
    pub ok: bool,
    #[serde(default)]
    pub diagnostics: DiagnosticsBody,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HostRouteInfo {
    #[serde(default)]
    pub family: String,
    #[serde(default)]
    pub dst: String,
    #[serde(default)]
    pub dev: String,
    #[serde(default)]
    pub table: String,
    #[serde(default)]
    pub metric: Option<u32>,
    #[serde(default)]
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ExternalWarning {
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub routes: Vec<HostRouteInfo>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HostLinkInfo {
    #[serde(default)]
    pub ifname: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub operstate: String,
    #[serde(default)]
    pub up: bool,
    #[serde(default)]
    pub ipv4: Vec<String>,
    #[serde(default)]
    pub ipv6: Vec<String>,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ExternalVpnInfo {
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub service_state: Option<String>,
    #[serde(default)]
    pub backend_state: Option<String>,
    #[serde(default)]
    pub exit_node_active: Option<bool>,
    #[serde(default)]
    pub management_connected: Option<bool>,
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub ipv4: Vec<String>,
    #[serde(default)]
    pub ipv6: Vec<String>,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ContainerRuntimeInfo {
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub service_state: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ContainerInfo {
    #[serde(default)]
    pub runtime: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub networks: String,
    #[serde(default)]
    pub ports: String,
    #[serde(default)]
    pub is_gluetun: bool,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct DetectedPortInfo {
    #[serde(default)]
    pub proto: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub bind_addr: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub cgroup: String,
    #[serde(default)]
    pub systemd_unit: String,
    #[serde(default)]
    pub container_name: String,
    #[serde(default)]
    pub container_runtime: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub is_kdeconnect: bool,
    #[serde(default)]
    pub allowed_on_lan: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExternalSnapshot {
    pub ok: bool,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub external_vpn_owns_default_route: bool,
    #[serde(default)]
    pub warning: ExternalWarning,
    #[serde(default)]
    pub default_routes: Vec<HostRouteInfo>,
    #[serde(default)]
    pub host_lan_ips: Vec<HostLinkInfo>,
    #[serde(default)]
    pub host_vpn_interfaces: Vec<HostLinkInfo>,
    #[serde(default)]
    pub external_vpns: Vec<ExternalVpnInfo>,
    #[serde(default)]
    pub runtimes: BTreeMap<String, ContainerRuntimeInfo>,
    #[serde(default)]
    pub containers: Vec<ContainerInfo>,
    #[serde(default)]
    pub detected_ports: Vec<DetectedPortInfo>,
    #[serde(default)]
    pub bridges: Vec<HostLinkInfo>,
    #[serde(default)]
    pub veth_count: u64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ServicePolicyInfo {
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub effective_target: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub external_direct_only: bool,
    #[serde(default)]
    pub auto_allowed: bool,
    #[serde(default)]
    pub has_explicit_policy: bool,
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub preset_id: String,
    #[serde(default)]
    pub preset_label: String,
    #[serde(default)]
    pub preset_summary: String,
    #[serde(default)]
    pub recommended_policy: String,
    #[serde(default)]
    pub active_state: String,
    #[serde(default)]
    pub sub_state: String,
    #[serde(default)]
    pub active_route: String,
    #[serde(default)]
    pub active_netns: String,
    #[serde(default)]
    pub needs_restart: bool,
    #[serde(default)]
    pub dropin_present: bool,
    #[serde(default)]
    pub profile_missing: bool,
    #[serde(default)]
    pub cgroup: String,
    #[serde(default)]
    pub cgroup_depth: u32,
    #[serde(default)]
    pub allowed_attempts: u64,
    #[serde(default)]
    pub blocked_attempts: u64,
    #[serde(default)]
    pub first_seen: u64,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub last_dest: String,
    #[serde(default)]
    pub last_proto: String,
    #[serde(default)]
    pub last_verdict: String,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SystemCriticalServiceInfo {
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub active_state: String,
    #[serde(default)]
    pub sub_state: String,
    #[serde(default)]
    pub cgroup: String,
    #[serde(default)]
    pub allowed_attempts: u64,
    #[serde(default)]
    pub blocked_attempts: u64,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub last_dest: String,
    #[serde(default)]
    pub last_proto: String,
    #[serde(default)]
    pub last_verdict: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AppPresetInfo {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub detected: bool,
    #[serde(default)]
    pub applied: bool,
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub lan_tcp: Vec<PortSpec>,
    #[serde(default)]
    pub lan_udp: Vec<PortSpec>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ServicesSnapshot {
    pub ok: bool,
    #[serde(default)]
    pub ebpf_active: bool,
    #[serde(default)]
    pub ebpf_error: Option<String>,
    #[serde(default = "default_true")]
    pub auto_allow_external_services: bool,
    #[serde(default)]
    pub system_critical_label: String,
    #[serde(default)]
    pub external_direct_only_label: String,
    #[serde(default)]
    pub effective_global: String,
    #[serde(default)]
    pub services: Vec<ServicePolicyInfo>,
    #[serde(default)]
    pub system_critical: Vec<SystemCriticalServiceInfo>,
    #[serde(default)]
    pub app_presets: Vec<AppPresetInfo>,
    #[serde(default)]
    pub external_observed_count: u64,
    #[serde(default)]
    pub recent_blocked_services: Vec<BlockedServiceEvent>,
    #[serde(default)]
    pub last_blocked_event: Option<BlockedServiceEvent>,
    #[serde(default)]
    pub services_path: String,
    #[serde(default)]
    pub history_path: String,
    #[serde(default)]
    pub services_error: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailsBody {
    #[serde(default)]
    pub firewall_active: bool,
    #[serde(default)]
    pub firewall_error: Option<String>,
    #[serde(default)]
    pub direct_cgroups_ok: bool,
    #[serde(default)]
    pub missing_direct_cgroups: Vec<MissingDirectCgroup>,
    #[serde(default)]
    pub direct_cgroup_level: Option<u32>,
    #[serde(default)]
    pub resolv_mode: Option<String>,
    #[serde(default)]
    pub resolv_target: Option<String>,
    #[serde(default)]
    pub tunnels: BTreeMap<String, TunnelStats>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailsResponse {
    pub ok: bool,
    #[serde(default)]
    pub details: Option<DetailsBody>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VpndClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl Default for VpndClient {
    fn default() -> Self {
        Self::system()
    }
}

impl VpndClient {
    pub fn system() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn raw_call(&self, payload: &Value) -> Result<Value, RpcError> {
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let mut encoded = serde_json::to_vec(payload)?;
        encoded.push(b'\n');
        stream.write_all(&encoded)?;

        let mut reader = BufReader::new(stream.take((MAX_RESPONSE_BYTES + 1) as u64));
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line.len() > MAX_RESPONSE_BYTES {
            return Err(RpcError::ResponseTooLarge);
        }
        let val: Value = serde_json::from_str(&line)?;
        if val.get("ok").and_then(Value::as_bool) == Some(false) {
            let msg = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Daemon returned ok=false")
                .to_owned();
            return Err(RpcError::DaemonError(msg));
        }
        Ok(val)
    }

    pub fn status(&self) -> Result<StatusResponse, RpcError> {
        let raw = self.raw_call(&serde_json::json!({ "action": "status" }))?;
        Ok(serde_json::from_value(raw)?)
    }

    pub fn get_profiles(&self) -> Result<ProfilesSnapshot, RpcError> {
        let raw = self.raw_call(&serde_json::json!({ "action": "get_profiles" }))?;
        Ok(serde_json::from_value(raw)?)
    }

    pub fn get_config(&self) -> Result<ConfigSnapshot, RpcError> {
        let raw = self.raw_call(&serde_json::json!({ "action": "get_config" }))?;
        Ok(serde_json::from_value(raw)?)
    }

    pub fn get_diagnostics(&self, log_lines: u16) -> Result<DiagnosticsSnapshot, RpcError> {
        let clamped = log_lines.min(200);
        let raw = self.raw_call(&serde_json::json!({
            "action": "get_diagnostics",
            "log_lines": clamped,
        }))?;
        Ok(serde_json::from_value(raw)?)
    }

    pub fn get_external(&self) -> Result<ExternalSnapshot, RpcError> {
        let raw = self.raw_call(&serde_json::json!({ "action": "get_external" }))?;
        Ok(serde_json::from_value(raw)?)
    }

    pub fn get_services(&self) -> Result<ServicesSnapshot, RpcError> {
        let raw = self.raw_call(&serde_json::json!({ "action": "get_services" }))?;
        Ok(serde_json::from_value(raw)?)
    }

    pub fn details(&self) -> Result<DetailsResponse, RpcError> {
        let raw = self.raw_call(&serde_json::json!({ "action": "details" }))?;
        Ok(serde_json::from_value(raw)?)
    }

    pub fn set_global_enabled(&self, enabled: bool) -> Result<DaemonState, RpcError> {
        let raw = self.raw_call(&serde_json::json!({
            "action": "set_global_enabled",
            "value": enabled,
        }))?;
        let parsed: StateMutationResponse = serde_json::from_value(raw)?;
        Ok(parsed.state)
    }

    pub fn set_global_route(&self, route: &str) -> Result<DaemonState, RpcError> {
        let raw = self.raw_call(&serde_json::json!({
            "action": "set_global_route",
            "route": route,
        }))?;
        let parsed: StateMutationResponse = serde_json::from_value(raw)?;
        Ok(parsed.state)
    }

    pub fn set_follow_global(&self, enabled: bool) -> Result<DaemonState, RpcError> {
        let raw = self.raw_call(&serde_json::json!({
            "action": "set_follow_global",
            "value": enabled,
        }))?;
        let parsed: StateMutationResponse = serde_json::from_value(raw)?;
        Ok(parsed.state)
    }

    pub fn set_always_open_picker(&self, enabled: bool) -> Result<DaemonState, RpcError> {
        let raw = self.raw_call(&serde_json::json!({
            "action": "set_always_open_picker",
            "value": enabled,
        }))?;
        let parsed: StateMutationResponse = serde_json::from_value(raw)?;
        Ok(parsed.state)
    }

    pub fn set_app_default(
        &self,
        app_id: &str,
        route: Option<&str>,
    ) -> Result<DaemonState, RpcError> {
        let raw = self.raw_call(&serde_json::json!({
            "action": "set_app_default",
            "app_id": app_id,
            "route": route,
        }))?;
        let parsed: StateMutationResponse = serde_json::from_value(raw)?;
        Ok(parsed.state)
    }

    pub fn reload(&self) -> Result<ReloadResponse, RpcError> {
        let raw = self.raw_call(&serde_json::json!({ "action": "reload" }))?;
        Ok(serde_json::from_value(raw)?)
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OfflineProfilesCache {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub updated_ts: u64,
    #[serde(default)]
    pub profiles: Vec<ProfileMeta>,
    #[serde(default)]
    pub profile_errors: Vec<String>,
}

/// Reads the sanitized `/var/lib/vpnd/profiles-meta.json` cache (zero PrivateKey exposure)
/// so imported profiles display immediately while `vpnd` is offline or unactivated.
pub fn read_offline_profiles_cache() -> Option<OfflineProfilesCache> {
    read_offline_profiles_cache_at(Path::new(DEFAULT_PROFILES_META_PATH))
}

pub fn read_offline_profiles_cache_at(path: &Path) -> Option<OfflineProfilesCache> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// Reads readable offline config/autostart/services files when the daemon socket is down.
pub fn read_offline_config_files() -> (
    Option<VpndConfig>,
    BTreeMap<String, String>,
    BTreeMap<String, String>,
) {
    read_offline_config_files_at(
        Path::new(DEFAULT_CFG_PATH),
        Path::new(DEFAULT_AUTOSTART_PATH),
        Path::new(DEFAULT_SERVICES_PATH),
    )
}

pub fn read_offline_config_files_at(
    cfg_path: &Path,
    autostart_path: &Path,
    services_path: &Path,
) -> (
    Option<VpndConfig>,
    BTreeMap<String, String>,
    BTreeMap<String, String>,
) {
    let cfg = std::fs::read_to_string(cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str::<VpndConfig>(&s).ok())
        .and_then(|c| c.validate_and_normalize().ok());
    let autostart = std::fs::read_to_string(autostart_path)
        .ok()
        .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
        .unwrap_or_default();
    let services = std::fs::read_to_string(services_path)
        .ok()
        .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
        .unwrap_or_default();
    (cfg, autostart, services)
}

pub fn read_notify_blocked_services_setting() -> Option<bool> {
    read_notify_blocked_services_setting_at(Path::new(DEFAULT_CFG_PATH))
}

pub fn read_notify_blocked_services_setting_at(path: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(path).ok()?;
    let cfg = serde_json::from_str::<VpndConfig>(&text).ok()?;
    Some(cfg.notify_blocked_services)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SystemActivationState {
    pub activated: bool,
    pub pre_install_state_exists: bool,
    pub nftables_conf_activated: bool,
    pub disabled_nics_exists: bool,
}

/// Checks whether vpnd host integration has been activated (pure unprivileged read-only inspection).
pub fn probe_system_activation_state() -> SystemActivationState {
    probe_system_activation_state_at(
        Path::new(DEFAULT_PRE_INSTALL_STATE_PATH),
        Path::new(DEFAULT_NFTABLES_CONF_PATH),
        Path::new(DEFAULT_DISABLED_NICS_PATH),
    )
}

pub fn probe_system_activation_state_at(
    pre_state_path: &Path,
    nft_conf_path: &Path,
    disabled_nics_path: &Path,
) -> SystemActivationState {
    let pre_install_state_exists = std::fs::symlink_metadata(pre_state_path).is_ok();
    let disabled_nics_exists = std::fs::symlink_metadata(disabled_nics_path).is_ok();
    let nftables_conf_activated = std::fs::read_to_string(nft_conf_path)
        .map(|s| s.contains("table inet app_gate"))
        .unwrap_or(false);
    SystemActivationState {
        activated: pre_install_state_exists || nftables_conf_activated || disabled_nics_exists,
        pre_install_state_exists,
        nftables_conf_activated,
        disabled_nics_exists,
    }
}

#[derive(Debug, Clone, Default)]
pub struct LocalNetworkIpsSnapshot {
    pub host_lan_ips: Vec<HostLinkInfo>,
    pub host_vpn_interfaces: Vec<HostLinkInfo>,
}

/// Unprivileged fallback probe of live host LAN and mesh/tunnel interface IPs via `ip -j`.
pub fn probe_local_network_ips() -> LocalNetworkIpsSnapshot {
    let mut out = LocalNetworkIpsSnapshot::default();
    let Ok(link_out) = Command::new("ip")
        .args(["-d", "-j", "link", "show"])
        .output()
    else {
        return out;
    };
    let Ok(addr_out) = Command::new("ip").args(["-j", "addr", "show"]).output() else {
        return out;
    };
    if !link_out.status.success() || !addr_out.status.success() {
        return out;
    }

    let links: Vec<Value> = serde_json::from_slice(&link_out.stdout).unwrap_or_default();
    let addrs: Vec<Value> = serde_json::from_slice(&addr_out.stdout).unwrap_or_default();

    let mut addr_map: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for iface in addrs {
        let Some(ifname) = iface.get("ifname").and_then(Value::as_str) else {
            continue;
        };
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        if let Some(list) = iface.get("addr_info").and_then(Value::as_array) {
            for a in list {
                let Some(local) = a.get("local").and_then(Value::as_str) else {
                    continue;
                };
                let fam = a.get("family").and_then(Value::as_str).unwrap_or("");
                let scope = a.get("scope").and_then(Value::as_str).unwrap_or("");
                if scope == "host" {
                    continue;
                }
                if fam == "inet" {
                    let s = local.to_owned();
                    if !v4.contains(&s) {
                        v4.push(s);
                    }
                } else if fam == "inet6" {
                    if scope == "link"
                        && !ifname.starts_with("wt")
                        && !ifname.starts_with("tailscale")
                        && !ifname.starts_with("zt")
                        && !ifname.starts_with("nebula")
                    {
                        continue;
                    }
                    let s = local.to_owned();
                    if !v6.contains(&s) {
                        v6.push(s);
                    }
                }
            }
        }
        addr_map.insert(ifname.to_owned(), (v4, v6));
    }

    for item in links {
        let Some(ifname) = item.get("ifname").and_then(Value::as_str) else {
            continue;
        };
        if ifname == "lo" {
            continue;
        }
        let kind = item
            .get("linkinfo")
            .and_then(|li| li.get("info_kind"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let operstate = item
            .get("operstate")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_owned();
        let flags: Vec<&str> = item
            .get("flags")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if flags.contains(&"LOOPBACK") {
            continue;
        }
        let up = flags.contains(&"UP");
        let (v4, v6) = addr_map.get(ifname).cloned().unwrap_or_default();

        let is_bridge = ifname == "docker0"
            || ["br-", "podman", "cni-", "virbr", "incusbr", "lxcbr"]
                .iter()
                .any(|p| ifname.starts_with(p))
            || matches!(kind.as_str(), "bridge" | "veth")
            || ifname.starts_with("veth");
        let is_vpn = !is_bridge
            && (matches!(kind.as_str(), "wireguard" | "tun" | "tap")
                || [
                    "wg",
                    "tun",
                    "tap",
                    "tailscale",
                    "wt",
                    "nb-",
                    "zt",
                    "nebula",
                    "proton",
                    "mullvad",
                    "nordlynx",
                    "ppp",
                ]
                .iter()
                .any(|p| ifname.starts_with(p)));

        if is_vpn {
            out.host_vpn_interfaces.push(HostLinkInfo {
                ifname: ifname.to_owned(),
                kind: if kind.is_empty() {
                    "tunnel".to_owned()
                } else {
                    kind
                },
                operstate,
                up,
                ipv4: v4,
                ipv6: v6,
                label: crate::config::SEPARATED_SERVICE_LABEL.to_owned(),
            });
        } else if !is_bridge && (!v4.is_empty() || !v6.is_empty()) {
            out.host_lan_ips.push(HostLinkInfo {
                ifname: ifname.to_owned(),
                kind: if kind.is_empty() {
                    "ether".to_owned()
                } else {
                    kind
                },
                operstate,
                up,
                ipv4: v4,
                ipv6: v6,
                label: String::new(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EmergencyNicScope, SingleInstancePolicy, format_port_spec_list};
    use std::os::unix::net::UnixListener;

    #[test]
    fn roundtrip_status_profiles_config_external_diag_and_mutations() {
        let tmp_dir = std::env::temp_dir().join(format!("vpnd-core-rpc-{}", std::process::id()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let sock_path = tmp_dir.join("vpnd.sock");
        let _ = std::fs::remove_file(&sock_path);

        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv = std::thread::spawn(move || {
            for stream in listener.incoming().take(7) {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let req: Value = serde_json::from_str(&req_line).unwrap();
                let resp = match req.get("action").and_then(Value::as_str) {
                    Some("status") => serde_json::json!({
                        "ok": true,
                        "firewall_ok": true,
                        "direct_cgroups_ok": true,
                        "missing_direct_cgroups": [],
                        "direct_cgroup_level": 2,
                        "state": {
                            "global_enabled": true,
                            "global_route": "wg1",
                            "follow_global": true,
                            "always_open_picker": false,
                            "app_defaults": {"firefox": "wg1"}
                        },
                        "profiles": ["wg1"],
                        "current_namespaces": {"wg1": "ns-wg1-g1"},
                        "effective_global": "wg1",
                        "active_units": {
                            "vpnd-vpn-wg1-firefox-1000.service": {
                                "app_id": "firefox",
                                "route": "wg1",
                                "ns": "ns-wg1-g1"
                            }
                        },
                        "notify_blocked_services": false,
                        "recent_blocked_services": [{
                            "unit": "immich.service",
                            "seq": 3,
                            "first_seen": 1000,
                            "last_seen": 1005,
                            "count": 2
                        }],
                        "last_blocked_event": {
                            "unit": "immich.service",
                            "seq": 3,
                            "first_seen": 1000,
                            "last_seen": 1005,
                            "count": 2
                        }
                    }),
                    Some("get_profiles") => serde_json::json!({
                        "ok": true,
                        "profiles": [{
                            "name": "wg1",
                            "hash": "abc",
                            "addresses": ["10.66.0.2/32"],
                            "dns": ["10.66.0.1"],
                            "mtu": 1420,
                            "has_private_key": true,
                            "interface_public_key": "PUBKEY123=",
                            "has_preshared_key": false,
                            "origin_host": "vpn.example.test",
                            "endpoints_v4": [{"ip": "198.51.100.2", "port": 51820}],
                            "endpoints_v6": [],
                            "peers": [],
                            "active_namespace": "ns-wg1-g1",
                            "is_global_route": true,
                            "file_mode": "0600",
                            "file_uid_ok": true,
                            "endpoint_stale": true,
                            "stale_reason": "Last WireGuard handshake was 240s ago"
                        }],
                        "profile_errors": [],
                        "pending_reload": false,
                        "global_route": "wg1",
                        "effective_global": "wg1"
                    }),
                    Some("get_config") => serde_json::json!({
                        "ok": true,
                        "config": {
                            "direct_dns": ["1.1.1.1"],
                            "single_instance_policy": "allow",
                            "multi_instance_apps": ["kitty"],
                            "allowed_loopback_tcp_ports": [1080],
                            "allowed_loopback_udp_ports": [],
                            "terminal": "kitty --",
                            "emergency_nic_scope": "physical_only"
                        },
                        "autostart": {"firefox": "wg1"},
                        "state": {"global_enabled": true, "global_route": "wg1"},
                        "config_matches_running": true,
                        "config_path": "/etc/vpnd/config.json",
                        "autostart_path": "/etc/vpnd/autostart.json"
                    }),
                    Some("get_diagnostics") => serde_json::json!({
                        "ok": true,
                        "diagnostics": {
                            "daemon": {"pid": 123, "uptime_s": 60, "systemd_version": 256, "cgroup_v2_ok": true, "sets_initialized": true},
                            "master": {"master_state": {"state": "on", "reason": "ok"}, "bypass_exists": false, "pending_disabled_nics": [], "emergency_nic_scope": "all_non_loopback"},
                            "firewall": {"active": true, "direct_cgroup_level": 2, "direct_cgroups_ok": true, "sets": {"lo_tcp_ports": [1080]}},
                            "dns": {"resolv_mode": "file", "resolv_target": "/etc/resolv.conf", "direct_dns": ["1.1.1.1"], "dns_probe_cached_ok": true, "active_dns_generations": ["gen-1"], "nm_connectivity_managed": true},
                            "runtime": {"active_units_count": 0, "orphan_netns": [], "profile_errors": []},
                            "recent_logs": ["2026-12-12T00:00:00+0530 host vpnd[123]: ready"]
                        }
                    }),
                    Some("get_external") => serde_json::json!({
                        "ok": true,
                        "label": "Separated · Not routed by vpnd",
                        "external_vpn_owns_default_route": true,
                        "warning": {"active": true, "severity": "warning", "message": "Tailscale owns default", "interfaces": ["tailscale0"], "routes": []},
                        "external_vpns": [{"tool": "tailscale", "name": "Tailscale", "installed": true, "active": true, "interfaces": ["tailscale0"], "label": "Separated · Not routed by vpnd"}],
                        "containers": [{"runtime": "docker", "id": "abc", "name": "gluetun", "image": "qmcgaw/gluetun", "state": "running", "is_gluetun": true, "label": "Separated · Not routed by vpnd"}],
                        "detected_ports": [{
                            "proto": "tcp",
                            "port": 9090,
                            "bind_addr": "0.0.0.0",
                            "process": "docker-proxy",
                            "container_name": "gluetun",
                            "container_runtime": "docker",
                            "source": "host+container",
                            "is_kdeconnect": false,
                            "allowed_on_lan": false
                        }],
                        "runtimes": {"docker": {"installed": true, "active": true, "service_state": "active"}},
                        "veth_count": 1
                    }),
                    Some("get_services") => serde_json::json!({
                        "ok": true,
                        "ebpf_active": true,
                        "system_critical_label": "System Critical · Uses network outside vpnd",
                        "effective_global": "wg1",
                        "services": [{
                            "unit": "immich.service",
                            "policy": "global",
                            "effective_target": "wg1",
                            "active_state": "active",
                            "active_route": "direct",
                            "needs_restart": true,
                            "allowed_attempts": 5,
                            "blocked_attempts": 1,
                            "last_dest": "1.1.1.1:443",
                            "last_proto": "tcp",
                            "last_verdict": "allowed",
                            "source": "both"
                        }],
                        "system_critical": [{
                            "unit": "NetworkManager.service",
                            "label": "System Critical · Uses network outside vpnd",
                            "active_state": "active",
                            "allowed_attempts": 2,
                            "blocked_attempts": 0
                        }],
                        "external_observed_count": 0
                    }),
                    Some("set_global_route") => serde_json::json!({
                        "ok": true,
                        "state": {
                            "global_enabled": true,
                            "global_route": req["route"],
                            "follow_global": false,
                            "always_open_picker": false,
                            "app_defaults": {}
                        }
                    }),
                    _ => serde_json::json!({"ok": false, "error": "unexpected"}),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                stream.write_all(&out).unwrap();
            }
        });

        let client = VpndClient::new(&sock_path);
        let st = client.status().unwrap();
        assert!(st.firewall_ok);
        assert_eq!(st.effective_global, "wg1");
        assert_eq!(st.active_units.len(), 1);
        assert!(!st.notify_blocked_services);
        assert_eq!(st.recent_blocked_services.len(), 1);
        assert_eq!(st.recent_blocked_services[0].unit, "immich.service");
        assert_eq!(st.last_blocked_event.as_ref().unwrap().seq, 3);

        let profs = client.get_profiles().unwrap();
        assert_eq!(profs.profiles.len(), 1);
        assert_eq!(
            profs.profiles[0].interface_public_key.as_deref(),
            Some("PUBKEY123=")
        );
        assert!(profs.profiles[0].endpoint_stale);
        assert!(profs.profiles[0].stale_reason.contains("240s"));

        let cfg = client.get_config().unwrap();
        assert!(cfg.config_matches_running);
        assert_eq!(
            cfg.config.single_instance_policy,
            SingleInstancePolicy::Allow
        );
        assert_eq!(
            cfg.config.emergency_nic_scope,
            EmergencyNicScope::PhysicalOnly
        );
        assert_eq!(
            cfg.autostart.get("firefox").map(String::as_str),
            Some("wg1")
        );

        let diag = client.get_diagnostics(50).unwrap();
        assert_eq!(diag.diagnostics.daemon.pid, 123);
        assert!(diag.diagnostics.firewall.active);
        assert_eq!(diag.diagnostics.recent_logs.len(), 1);

        let ext = client.get_external().unwrap();
        assert!(ext.external_vpn_owns_default_route);
        assert!(ext.containers[0].is_gluetun);
        assert_eq!(ext.external_vpns[0].name, "Tailscale");
        assert_eq!(ext.detected_ports.len(), 1);
        assert_eq!(ext.detected_ports[0].container_name, "gluetun");

        let svcs = client.get_services().unwrap();
        assert!(svcs.ebpf_active);
        assert_eq!(svcs.services.len(), 1);
        assert!(svcs.services[0].needs_restart);
        assert_eq!(svcs.system_critical[0].unit, "NetworkManager.service");

        let mutated = client.set_global_route("direct").unwrap();
        assert_eq!(mutated.global_route, "direct");

        srv.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn reads_offline_profile_cache_config_and_activation_probes() {
        let tmp_dir =
            std::env::temp_dir().join(format!("vpnd-core-offline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let meta_path = tmp_dir.join("profiles-meta.json");
        std::fs::write(
            &meta_path,
            serde_json::json!({
                "version": 1,
                "updated_ts": 123456,
                "profiles": [{
                    "name": "warp",
                    "hash": "deadbeef",
                    "addresses": ["172.16.0.2/32"],
                    "dns": ["1.1.1.1"],
                    "mtu": 1280,
                    "has_private_key": true,
                    "origin_host": "engage.cloudflareclient.com",
                    "endpoints_v4": [{"ip": "162.159.192.1", "port": 2408}],
                    "endpoints_v6": [],
                    "peers": [{"endpoint": "162.159.192.1:2408", "origin_host": "engage.cloudflareclient.com"}],
                    "file_mode": "0600",
                    "file_uid_ok": true
                }],
                "profile_errors": []
            })
            .to_string(),
        )
        .unwrap();
        let cached = read_offline_profiles_cache_at(&meta_path).unwrap();
        assert_eq!(cached.profiles.len(), 1);
        assert_eq!(cached.profiles[0].name.as_deref(), Some("warp"));
        assert_eq!(
            cached.profiles[0].origin_host,
            "engage.cloudflareclient.com"
        );
        assert_eq!(
            cached.profiles[0].peers[0].origin_host,
            "engage.cloudflareclient.com"
        );

        let cfg_path = tmp_dir.join("config.json");
        let auto_path = tmp_dir.join("autostart.json");
        let svc_path = tmp_dir.join("services.json");
        std::fs::write(
            &cfg_path,
            r#"{"direct_dns":["1.1.1.1"],"lan_inbound_tcp_ports":[8080,"1714-1764"],"lan_inbound_udp_ports":["1714-1764"]}"#,
        )
        .unwrap();
        std::fs::write(&auto_path, r#"{"kdeconnectd":"direct"}"#).unwrap();
        std::fs::write(&svc_path, r#"{"docker.service":"direct"}"#).unwrap();
        let (cfg, auto, svcs) = read_offline_config_files_at(&cfg_path, &auto_path, &svc_path);
        let cfg = cfg.unwrap();
        assert_eq!(
            format_port_spec_list(&cfg.lan_inbound_tcp_ports),
            "1714-1764, 8080"
        );
        assert_eq!(auto.get("kdeconnectd").map(String::as_str), Some("direct"));
        assert_eq!(
            svcs.get("docker.service").map(String::as_str),
            Some("direct")
        );

        let pre_state = tmp_dir.join("pre-install-state");
        let nft_conf = tmp_dir.join("nftables.conf");
        let disabled_nics = tmp_dir.join("disabled-nics.json");
        let inactive = probe_system_activation_state_at(&pre_state, &nft_conf, &disabled_nics);
        assert!(!inactive.activated);

        std::fs::write(&nft_conf, "table inet app_gate { }").unwrap();
        let active = probe_system_activation_state_at(&pre_state, &nft_conf, &disabled_nics);
        assert!(active.activated);
        assert!(active.nftables_conf_activated);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
