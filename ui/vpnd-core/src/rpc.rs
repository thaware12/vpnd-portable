use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_SOCKET_PATH: &str = "/run/vpnd/vpnd.sock";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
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

#[derive(Debug, Clone, Deserialize, Default)]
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

#[derive(Debug, Clone, Deserialize, Default)]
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
    pub missing_direct_cgroups: Vec<Value>,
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
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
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
}

#[derive(Debug, Clone, Deserialize)]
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
    pub config: Value,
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

#[derive(Debug, Clone, Deserialize)]
pub struct DiagnosticsSnapshot {
    pub ok: bool,
    #[serde(default)]
    pub diagnostics: Value,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExternalSnapshot {
    pub ok: bool,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub external_vpn_owns_default_route: bool,
    #[serde(default)]
    pub warning: Value,
    #[serde(default)]
    pub external_vpns: Vec<Value>,
    #[serde(default)]
    pub containers: Vec<Value>,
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
    pub missing_direct_cgroups: Vec<Value>,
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

    pub fn details(&self) -> Result<DetailsResponse, RpcError> {
        let raw = self.raw_call(&serde_json::json!({ "action": "details" }))?;
        Ok(serde_json::from_value(raw)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn roundtrip_status_and_profiles_over_unix_socket() {
        let tmp_dir = std::env::temp_dir().join(format!("vpnd-core-rpc-{}", std::process::id()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let sock_path = tmp_dir.join("vpnd.sock");
        let _ = std::fs::remove_file(&sock_path);

        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv = std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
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
                            "endpoints_v4": [{"ip": "198.51.100.2", "port": 51820}],
                            "endpoints_v6": [],
                            "peers": [],
                            "active_namespace": "ns-wg1-g1",
                            "is_global_route": true,
                            "file_mode": "0600",
                            "file_uid_ok": true
                        }],
                        "profile_errors": [],
                        "pending_reload": false,
                        "global_route": "wg1",
                        "effective_global": "wg1"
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

        let profs = client.get_profiles().unwrap();
        assert_eq!(profs.profiles.len(), 1);
        assert_eq!(profs.profiles[0].interface_public_key.as_deref(), Some("PUBKEY123="));

        srv.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&tmp_dir);
    }
}
