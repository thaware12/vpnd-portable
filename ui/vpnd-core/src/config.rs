use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const RESERVED_ROUTE_NAMES: &[&str] = &["global", "direct", "offline"];
pub const SKIP_SYSTEM_APP_IDS: &[&str] = &[
    "vpn-picker",
    "vpnd-picker",
    "vpn-tray",
    "vpnd-tray",
    "vpnd-manager",
];

pub const SYSTEM_CRITICAL_LABEL: &str = "System Critical · Uses network outside vpnd";
pub const SEPARATED_SERVICE_LABEL: &str = "Separated · Not routed by vpnd";
pub const SEPARATED_DIRECT_ONLY_LABEL: &str = "External · Managed outside vpnd";

const VPND_INTERNAL_UNIT_PREFIXES: &[&str] = &[
    "vpnd-direct-",
    "vpnd-vpn-",
    "vpnd-offline-",
    "vpnd-dnsprobe-",
    "vpnd-master-",
];

const PROTECTED_SERVICE_EXACT: &[&str] = &[
    "vpnd.service",
    "nftables.service",
    "networkmanager.service",
    "networkmanager-wait-online.service",
    "networkmanager-dispatcher.service",
    "systemd-resolved.service",
    "systemd-networkd.service",
    "systemd-networkd-wait-online.service",
    "dbus.service",
    "dbus-broker.service",
    "dbus-daemon.service",
    "dbus-org.freedesktop.resolve1.service",
    "dbus-org.freedesktop.network1.service",
    "dbus-org.freedesktop.nm-dispatcher.service",
    "polkit.service",
    "wpa_supplicant.service",
    "iwd.service",
    "dhcpcd.service",
    "dhclient.service",
    "connman.service",
    "systemd-udevd.service",
    "systemd-journald.service",
    "systemd-logind.service",
    "systemd-machined.service",
    "systemd-userdbd.service",
    "systemd-homed.service",
    "greetd.service",
    "sddm.service",
    "gdm.service",
    "lightdm.service",
    "display-manager.service",
];

const PROTECTED_SERVICE_PREFIXES: &[&str] = &[
    "networkmanager",
    "systemd-resolved",
    "systemd-networkd",
    "dbus",
    "wpa_supplicant@",
    "dhcpcd@",
    "dhclient@",
    "user@",
];

const EXTERNAL_SERVICE_EXACT: &[&str] = &[
    "docker.service",
    "docker.socket",
    "containerd.service",
    "podman.service",
    "podman.socket",
    "crio.service",
    "libvirtd.service",
    "virtqemud.service",
    "lxc.service",
    "incus.service",
    "waydroid-container.service",
    "tailscaled.service",
    "netbird.service",
    "zerotier-one.service",
    "nebula.service",
    "mullvad-daemon.service",
    "nordvpnd.service",
    "cloudflare-warp.service",
];

const EXTERNAL_SERVICE_PREFIXES: &[&str] = &["wg-quick@", "openvpn", "protonvpn", "nebula@"];

pub const DEFAULT_MULTI_INSTANCE_APPS: &[&str] = &[
    "kitty",
    "alacritty",
    "foot",
    "wezterm",
    "konsole",
    "gnome-terminal",
    "bash",
    "zsh",
    "sh",
    "python3",
    "sleep",
    "yazi",
    "thunar",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SingleInstancePolicy {
    #[default]
    Block,
    Allow,
}

impl SingleInstancePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Allow => "allow",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyNicScope {
    #[default]
    AllNonLoopback,
    PhysicalOnly,
}

impl EmergencyNicScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllNonLoopback => "all_non_loopback",
            Self::PhysicalOnly => "physical_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortSpec {
    pub start: u16,
    pub end: u16,
}

impl PortSpec {
    pub fn single(port: u16) -> Result<Self, ConfigError> {
        if port == 0 {
            return Err(ConfigError("Port must be between 1 and 65535".to_owned()));
        }
        Ok(Self {
            start: port,
            end: port,
        })
    }

    pub fn range(start: u16, end: u16) -> Result<Self, ConfigError> {
        if start == 0 || end == 0 || start > end {
            return Err(ConfigError(format!(
                "Invalid port range '{start}-{end}' (must satisfy 1 <= start <= end <= 65535)"
            )));
        }
        Ok(Self { start, end })
    }

    pub fn parse_str(raw: &str) -> Result<Self, ConfigError> {
        let s = raw.trim();
        if let Some((a, b)) = s.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| ConfigError(format!("Invalid port range '{s}'")))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| ConfigError(format!("Invalid port range '{s}'")))?;
            Self::range(start, end)
        } else {
            let p = validate_port_str(s)?;
            Self::single(p)
        }
    }
}

impl std::fmt::Display for PortSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl Serialize for PortSpec {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if self.start == self.end {
            serializer.serialize_u16(self.start)
        } else {
            serializer.serialize_str(&format!("{}-{}", self.start, self.end))
        }
    }
}

impl<'de> Deserialize<'de> for PortSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawPortSpec {
            Int(u16),
            Str(String),
        }
        match RawPortSpec::deserialize(deserializer)? {
            RawPortSpec::Int(p) => PortSpec::single(p).map_err(serde::de::Error::custom),
            RawPortSpec::Str(s) => PortSpec::parse_str(&s).map_err(serde::de::Error::custom),
        }
    }
}

pub fn parse_port_spec_list_text(raw: &str, field: &str) -> Result<Vec<PortSpec>, ConfigError> {
    let mut out = Vec::new();
    for tok in raw
        .split([',', '\n', ' '])
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        out.push(PortSpec::parse_str(tok)?);
    }
    normalize_port_specs(&out, field)
}

pub fn format_port_spec_list(specs: &[PortSpec]) -> String {
    specs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn normalize_port_specs(raw: &[PortSpec], field: &str) -> Result<Vec<PortSpec>, ConfigError> {
    if raw.len() > 256 {
        return Err(ConfigError(format!(
            "'{field}' exceeds maximum of 256 entries"
        )));
    }
    let mut sorted = raw.to_vec();
    for spec in &sorted {
        if spec.start == 0 || spec.end == 0 || spec.start > spec.end {
            return Err(ConfigError(format!("'{field}' invalid port entry: {spec}")));
        }
    }
    sorted.sort();
    let mut merged: Vec<PortSpec> = Vec::with_capacity(sorted.len());
    for spec in sorted {
        if let Some(last) = merged.last_mut()
            && spec.start <= last.end.saturating_add(1)
        {
            if spec.end > last.end {
                last.end = spec.end;
            }
            continue;
        }
        merged.push(spec);
    }
    Ok(merged)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceClass {
    Controllable,
    ExternalSeparated,
    SystemCritical,
    VpndInternal,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VpndConfig {
    pub direct_dns: Vec<String>,
    pub single_instance_policy: SingleInstancePolicy,
    pub multi_instance_apps: Vec<String>,
    pub allowed_loopback_tcp_ports: Vec<u16>,
    pub allowed_loopback_udp_ports: Vec<u16>,
    pub lan_inbound_tcp_ports: Vec<PortSpec>,
    pub lan_inbound_udp_ports: Vec<PortSpec>,
    pub auto_allow_container_lan_ports: bool,
    #[serde(default = "default_true")]
    pub auto_allow_external_services: bool,
    #[serde(default = "default_true")]
    pub notify_blocked_services: bool,
    pub terminal: String,
    pub emergency_nic_scope: EmergencyNicScope,
}

impl Default for VpndConfig {
    fn default() -> Self {
        Self {
            direct_dns: vec!["1.1.1.1".to_owned(), "9.9.9.9".to_owned()],
            single_instance_policy: SingleInstancePolicy::Block,
            multi_instance_apps: DEFAULT_MULTI_INSTANCE_APPS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            allowed_loopback_tcp_ports: Vec::new(),
            allowed_loopback_udp_ports: Vec::new(),
            lan_inbound_tcp_ports: Vec::new(),
            lan_inbound_udp_ports: Vec::new(),
            auto_allow_container_lan_ports: false,
            auto_allow_external_services: true,
            notify_blocked_services: true,
            terminal: String::new(),
            emergency_nic_scope: EmergencyNicScope::AllNonLoopback,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl VpndConfig {
    pub fn validate_and_normalize(&self) -> Result<Self, ConfigError> {
        if self.direct_dns.is_empty() {
            return Err(ConfigError(
                "'direct_dns' must contain at least one DNS IP address".to_owned(),
            ));
        }
        if self.direct_dns.len() > 8 {
            return Err(ConfigError(
                "'direct_dns' cannot exceed 8 servers".to_owned(),
            ));
        }
        let mut dns_out = Vec::new();
        let mut seen_dns = BTreeSet::new();
        for raw in &self.direct_dns {
            let norm = validate_direct_dns_entry(raw)?;
            if seen_dns.insert(norm.clone()) {
                dns_out.push(norm);
            }
        }

        if self.multi_instance_apps.len() > 256 {
            return Err(ConfigError(
                "'multi_instance_apps' exceeds maximum of 256 entries".to_owned(),
            ));
        }
        let mut multi_out = Vec::new();
        let mut seen_multi = BTreeSet::new();
        for raw in &self.multi_instance_apps {
            let clean = validate_multi_instance_app(raw)?;
            if seen_multi.insert(clean.clone()) {
                multi_out.push(clean);
            }
        }

        let lo_tcp = normalize_ports(
            &self.allowed_loopback_tcp_ports,
            "allowed_loopback_tcp_ports",
        )?;
        let lo_udp = normalize_ports(
            &self.allowed_loopback_udp_ports,
            "allowed_loopback_udp_ports",
        )?;
        let lan_tcp = normalize_port_specs(&self.lan_inbound_tcp_ports, "lan_inbound_tcp_ports")?;
        let lan_udp = normalize_port_specs(&self.lan_inbound_udp_ports, "lan_inbound_udp_ports")?;
        let term = validate_terminal_spec(&self.terminal)?;

        Ok(Self {
            direct_dns: dns_out,
            single_instance_policy: self.single_instance_policy,
            multi_instance_apps: multi_out,
            allowed_loopback_tcp_ports: lo_tcp,
            allowed_loopback_udp_ports: lo_udp,
            lan_inbound_tcp_ports: lan_tcp,
            lan_inbound_udp_ports: lan_udp,
            auto_allow_container_lan_ports: self.auto_allow_container_lan_ports,
            auto_allow_external_services: self.auto_allow_external_services,
            notify_blocked_services: self.notify_blocked_services,
            terminal: term,
            emergency_nic_scope: self.emergency_nic_scope,
        })
    }
}

pub fn validate_profile_name(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 12 {
        return Err(ConfigError(
            "Profile name must be 1-12 chars [a-zA-Z0-9_-]".to_owned(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(ConfigError(
            "Profile name must contain only [a-zA-Z0-9_-]".to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if RESERVED_ROUTE_NAMES.contains(&lower.as_str()) {
        return Err(ConfigError(format!("Profile name '{trimmed}' is reserved")));
    }
    Ok(trimmed.to_owned())
}

pub fn validate_direct_dns_entry(raw: &str) -> Result<String, ConfigError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(ConfigError(
            "'direct_dns' entries must be non-empty IP addresses".to_owned(),
        ));
    }
    let ip: IpAddr = s
        .parse()
        .map_err(|_| ConfigError(format!("Invalid direct_dns IP '{s}'")))?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return Err(ConfigError(format!("Forbidden direct_dns IP '{s}'")));
    }
    Ok(ip.to_string())
}

pub fn validate_multi_instance_app(raw: &str) -> Result<String, ConfigError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return Err(ConfigError(
            "Multi-instance app name must be 1-64 chars".to_owned(),
        ));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        return Err(ConfigError(format!(
            "Invalid multi_instance_apps entry '{s}' (allowed: [a-zA-Z0-9._+-])"
        )));
    }
    Ok(s.to_owned())
}

pub fn validate_port_str(raw: &str) -> Result<u16, ConfigError> {
    let s = raw.trim();
    let port: u16 = s
        .parse()
        .map_err(|_| ConfigError(format!("Invalid port '{s}' (expected 1-65535)")))?;
    if port == 0 {
        return Err(ConfigError("Port must be between 1 and 65535".to_owned()));
    }
    Ok(port)
}

fn normalize_ports(raw: &[u16], field: &str) -> Result<Vec<u16>, ConfigError> {
    if raw.len() > 256 {
        return Err(ConfigError(format!(
            "'{field}' exceeds maximum of 256 ports"
        )));
    }
    let mut set = BTreeSet::new();
    for &p in raw {
        if p == 0 {
            return Err(ConfigError(format!(
                "'{field}' port out of range (1-65535): 0"
            )));
        }
        set.insert(p);
    }
    Ok(set.into_iter().collect())
}

pub fn validate_terminal_spec(raw: &str) -> Result<String, ConfigError> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 128 {
        return Err(ConfigError(
            "'terminal' exceeds maximum length of 128 characters".to_owned(),
        ));
    }
    if s.chars().any(|c| {
        matches!(
            c,
            ';' | '&' | '|' | '`' | '$' | '(' | ')' | '<' | '>' | '\n' | '\r' | '\0'
        )
    }) {
        return Err(ConfigError(
            "'terminal' contains forbidden shell metacharacters".to_owned(),
        ));
    }
    let first = s.split_whitespace().next().unwrap_or("");
    if first.is_empty() || first.split('/').any(|part| part == "..") {
        return Err(ConfigError("Invalid 'terminal' executable".to_owned()));
    }
    Ok(s.to_owned())
}

pub fn validate_app_id(raw: &str) -> Result<String, ConfigError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 {
        return Err(ConfigError("App ID must be 1-128 chars".to_owned()));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(ConfigError(format!(
            "Invalid app_id '{s}' (allowed: [a-zA-Z0-9._-])"
        )));
    }
    if SKIP_SYSTEM_APP_IDS.contains(&s) {
        return Err(ConfigError(format!(
            "App ID '{s}' is managed by vpnd and cannot be set"
        )));
    }
    Ok(s.to_owned())
}

pub fn validate_autostart_map(
    entries: &BTreeMap<String, String>,
    available_profiles: &[String],
) -> Result<BTreeMap<String, String>, ConfigError> {
    if entries.len() > 256 {
        return Err(ConfigError(
            "Autostart policy exceeds maximum of 256 entries".to_owned(),
        ));
    }
    let mut allowed: BTreeSet<&str> = ["global", "direct", "offline"].into_iter().collect();
    for p in available_profiles {
        allowed.insert(p.as_str());
    }
    let mut out = BTreeMap::new();
    for (raw_id, raw_route) in entries {
        let app_id = validate_app_id(raw_id)?;
        let route = raw_route.trim();
        if !allowed.contains(route) {
            return Err(ConfigError(format!(
                "Invalid autostart route '{route}' for '{app_id}'"
            )));
        }
        out.insert(app_id, route.to_owned());
    }
    Ok(out)
}

pub fn classify_service_unit(unit: &str) -> ServiceClass {
    let lower = unit.trim().to_ascii_lowercase();
    if VPND_INTERNAL_UNIT_PREFIXES
        .iter()
        .any(|p| lower.starts_with(p))
    {
        return ServiceClass::VpndInternal;
    }
    if EXTERNAL_SERVICE_EXACT.contains(&lower.as_str())
        || EXTERNAL_SERVICE_PREFIXES
            .iter()
            .any(|p| lower.starts_with(p))
    {
        return ServiceClass::ExternalSeparated;
    }
    if PROTECTED_SERVICE_EXACT.contains(&lower.as_str())
        || PROTECTED_SERVICE_PREFIXES
            .iter()
            .any(|p| lower.starts_with(p))
    {
        return ServiceClass::SystemCritical;
    }
    ServiceClass::Controllable
}

pub fn validate_service_unit_name(raw: &str) -> Result<String, ConfigError> {
    let mut unit = raw.trim().to_owned();
    if unit.is_empty() {
        return Err(ConfigError("Service unit name cannot be empty".to_owned()));
    }
    if !unit.ends_with(".service") && !unit.contains('@') && !unit.contains('.') {
        unit.push_str(".service");
    }
    if unit.len() > 128 {
        return Err(ConfigError(
            "Service unit name exceeds maximum length of 128 characters".to_owned(),
        ));
    }
    if unit.contains('/')
        || unit.contains("..")
        || unit.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ConfigError(format!("Invalid service unit name '{raw}'")));
    }
    let stem = match unit.strip_suffix(".service") {
        Some(s) if !s.is_empty() && s.len() <= 120 => s,
        _ => {
            return Err(ConfigError(format!(
                "Service unit must end with .service: '{raw}'"
            )));
        }
    };
    if !stem
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '-'))
    {
        return Err(ConfigError(format!(
            "Invalid systemd .service unit name '{raw}'"
        )));
    }

    match classify_service_unit(&unit) {
        ServiceClass::VpndInternal => Err(ConfigError(format!(
            "Service '{unit}' is managed internally by vpnd"
        ))),
        ServiceClass::SystemCritical => Err(ConfigError(format!(
            "Service '{unit}' is {SYSTEM_CRITICAL_LABEL} and cannot be routed"
        ))),
        ServiceClass::Controllable | ServiceClass::ExternalSeparated => Ok(unit),
    }
}

pub fn validate_service_policy(
    raw_unit: &str,
    raw_policy: &str,
) -> Result<(String, String), ConfigError> {
    let unit = validate_service_unit_name(raw_unit)?;
    let pol = raw_policy.trim();
    if pol.is_empty() {
        return Err(ConfigError("Service policy cannot be empty".to_owned()));
    }
    if classify_service_unit(&unit) == ServiceClass::ExternalSeparated
        && !matches!(pol, "block" | "direct")
    {
        return Err(ConfigError(format!(
            "External service '{unit}' ({SEPARATED_SERVICE_LABEL}) only supports 'direct' or 'block'; VPN routing is not permitted"
        )));
    }
    Ok((unit, pol.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_profile_names_and_reserved() {
        assert_eq!(validate_profile_name("mullvad-us1").unwrap(), "mullvad-us1");
        assert_eq!(validate_profile_name("wg_0").unwrap(), "wg_0");
        for bad in [
            "",
            "toolongprofile",
            "../evil",
            "a/b",
            "bad.name",
            "global",
            "direct",
            "offline",
            "GLOBAL",
        ] {
            assert!(
                validate_profile_name(bad).is_err(),
                "expected err for {bad}"
            );
        }
    }

    #[test]
    fn validates_and_normalizes_config() {
        let cfg = VpndConfig {
            direct_dns: vec![
                "1.1.1.1".into(),
                "1.1.1.1".into(),
                "2606:4700:4700::1111".into(),
            ],
            single_instance_policy: SingleInstancePolicy::Allow,
            multi_instance_apps: vec!["kitty".into(), "kitty".into(), "alacritty".into()],
            allowed_loopback_tcp_ports: vec![8080, 1080, 8080],
            allowed_loopback_udp_ports: vec![5353],
            lan_inbound_tcp_ports: vec![
                PortSpec::single(8080).unwrap(),
                PortSpec::single(22).unwrap(),
                PortSpec::range(1714, 1764).unwrap(),
            ],
            lan_inbound_udp_ports: vec![PortSpec::range(1714, 1764).unwrap()],
            auto_allow_container_lan_ports: true,
            auto_allow_external_services: false,
            notify_blocked_services: false,
            terminal: "  wezterm start --  ".into(),
            emergency_nic_scope: EmergencyNicScope::PhysicalOnly,
        };
        let norm = cfg.validate_and_normalize().unwrap();
        assert_eq!(norm.direct_dns, vec!["1.1.1.1", "2606:4700:4700::1111"]);
        assert_eq!(norm.multi_instance_apps, vec!["kitty", "alacritty"]);
        assert_eq!(norm.allowed_loopback_tcp_ports, vec![1080, 8080]);
        assert_eq!(norm.lan_inbound_tcp_ports.len(), 3);
        assert!(norm.auto_allow_container_lan_ports);
        assert!(!norm.auto_allow_external_services);
        assert!(!norm.notify_blocked_services);
        assert!(!VpndConfig::default().auto_allow_container_lan_ports);
        assert!(VpndConfig::default().auto_allow_external_services);
        assert!(VpndConfig::default().notify_blocked_services);
        assert_eq!(norm.terminal, "wezterm start --");
        let partial: VpndConfig = serde_json::from_str(r#"{"direct_dns":["1.1.1.1"]}"#).unwrap();
        assert!(partial.auto_allow_external_services);
        assert!(partial.notify_blocked_services);
    }

    #[test]
    fn rejects_bad_dns_terminal_and_autostart() {
        assert!(validate_direct_dns_entry("127.0.0.1").is_err());
        assert!(validate_direct_dns_entry("0.0.0.0").is_err());
        assert!(validate_direct_dns_entry("224.0.0.1").is_err());
        assert!(validate_terminal_spec("kitty; rm -rf /").is_err());
        assert!(validate_terminal_spec("$(id)").is_err());
        assert!(validate_terminal_spec("../kitty").is_err());

        let mut auto = BTreeMap::new();
        auto.insert("firefox".into(), "wg1".into());
        assert!(validate_autostart_map(&auto, &["wg1".into()]).is_ok());
        assert!(validate_autostart_map(&auto, &[]).is_err());

        auto.insert("vpnd-manager".into(), "direct".into());
        assert!(validate_autostart_map(&auto, &["wg1".into()]).is_err());
    }

    #[test]
    fn validates_service_unit_names_and_rejects_protected_or_external_vpn() {
        assert_eq!(
            validate_service_unit_name("immich").unwrap(),
            "immich.service"
        );
        assert_eq!(
            validate_service_unit_name("syncthing@alice.service").unwrap(),
            "syncthing@alice.service"
        );
        // Option A: external services accept direct/block only and reject global/profile VPN routes
        assert_eq!(
            validate_service_policy("docker.service", "direct").unwrap(),
            ("docker.service".to_owned(), "direct".to_owned())
        );
        assert!(validate_service_policy("docker.service", "global").is_err());
        assert!(validate_service_policy("tailscaled.service", "us_ca").is_err());
        for bad in [
            "",
            "bad/unit.service",
            "../evil.service",
            "NetworkManager.service",
            "systemd-resolved.service",
            "dbus.service",
            "dbus-broker.service",
            "vpnd.service",
            "vpnd-direct-firefox.service",
        ] {
            assert!(
                validate_service_unit_name(bad).is_err(),
                "expected err for {bad}"
            );
        }
    }

    #[test]
    fn parses_normalizes_and_serializes_port_specs_and_intervals() {
        let specs =
            parse_port_spec_list_text("8888, 1714-1764, 8080, 1720-1750, 8080", "lan").unwrap();
        assert_eq!(format_port_spec_list(&specs), "1714-1764, 8080, 8888");
        let encoded = serde_json::to_value(&specs).unwrap();
        assert_eq!(encoded, serde_json::json!(["1714-1764", 8080, 8888]));
        let decoded: Vec<PortSpec> = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, specs);

        assert!(PortSpec::parse_str("0").is_err());
        assert!(PortSpec::parse_str("1764-1714").is_err());
        assert!(PortSpec::parse_str("70000").is_err());
        assert!(PortSpec::parse_str("abc-def").is_err());
    }
}
