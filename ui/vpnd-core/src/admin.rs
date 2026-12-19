use crate::config::{
    VpndConfig, validate_app_id, validate_autostart_map, validate_profile_name,
    validate_service_policy, validate_service_unit_name, validate_terminal_spec,
};
use crate::paths::{resolve_pkexec_bin, resolve_system_bin};
use crate::rpc::ProfileMeta;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub const DEFAULT_VPN_ADMIN_BIN: &str = "/usr/local/bin/vpn-admin";
pub const DEFAULT_VPN_MASTER_BIN: &str = "/usr/local/bin/vpn-master";
pub const DEFAULT_VPN_SETUP_BIN: &str = "/usr/local/bin/vpn-setup";
pub const DEFAULT_VPN_RUN_BIN: &str = "/usr/local/bin/vpn-run";
pub const DEFAULT_PKEXEC_BIN: &str = "pkexec";
pub const DIRECT_TERMINAL_FALLBACKS: &[&str] = &[
    "kitty",
    "alacritty",
    "foot",
    "wezterm",
    "ghostty",
    "konsole",
    "gnome-terminal",
    "xterm",
];

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct EndpointResolution {
    #[serde(default)]
    pub origin_host: String,
    #[serde(default)]
    pub resolved_ip: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub family: u8,
    #[serde(default)]
    pub endpoint: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValidateProfileResult {
    pub ok: bool,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub valid: Option<bool>,
    #[serde(default)]
    pub profile: Option<ProfileMeta>,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub resolutions: Vec<EndpointResolution>,
    #[serde(default)]
    pub suggested_name: Option<String>,
    #[serde(default)]
    pub stripped_directives: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub already_exists: Option<bool>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImportProfileResult {
    pub ok: bool,
    #[serde(default)]
    pub profile: Option<ProfileMeta>,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub resolutions: Vec<EndpointResolution>,
    #[serde(default)]
    pub overwritten: bool,
    #[serde(default)]
    pub stripped_directives: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub daemon_active: bool,
    #[serde(default)]
    pub reloaded: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReresolveEndpointResult {
    pub ok: bool,
    #[serde(default)]
    pub profile: Option<ProfileMeta>,
    #[serde(default)]
    pub resolutions: Vec<EndpointResolution>,
    #[serde(default)]
    pub daemon_active: bool,
    #[serde(default)]
    pub reloaded: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApplyPresetsResult {
    pub ok: bool,
    #[serde(default)]
    pub presets_requested: Vec<String>,
    #[serde(default)]
    pub app_presets_applied: Vec<String>,
    #[serde(default)]
    pub app_defaults_desired: BTreeMap<String, String>,
    #[serde(default)]
    pub units_applied: Vec<String>,
    #[serde(default)]
    pub restarted_units: Vec<String>,
    #[serde(default)]
    pub desktop_synced: bool,
    #[serde(default)]
    pub config: VpndConfig,
    #[serde(default)]
    pub services: BTreeMap<String, String>,
    #[serde(default)]
    pub daemon_active: bool,
    #[serde(default)]
    pub reloaded: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupCommandResult {
    pub activated: bool,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RemoveProfileResult {
    pub ok: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub removed: bool,
    #[serde(default)]
    pub daemon_active: bool,
    #[serde(default)]
    pub reloaded: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WriteConfigResult {
    pub ok: bool,
    #[serde(default)]
    pub config: VpndConfig,
    #[serde(default)]
    pub daemon_active: bool,
    #[serde(default)]
    pub reloaded: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WriteAutostartResult {
    pub ok: bool,
    #[serde(default)]
    pub autostart: BTreeMap<String, String>,
    #[serde(default)]
    pub desktop_synced: bool,
    #[serde(default)]
    pub sync_skipped_reason: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResyncDesktopResult {
    pub ok: bool,
    #[serde(default)]
    pub desktop_synced: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServicePolicyResult {
    pub ok: bool,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub services: BTreeMap<String, String>,
    #[serde(default)]
    pub restarted: bool,
    #[serde(default)]
    pub daemon_active: bool,
    #[serde(default)]
    pub reloaded: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RestartServiceResult {
    pub ok: bool,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub restarted: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterCommandResult {
    pub enabled: bool,
    pub partial_nic_restore: bool,
    pub message: String,
}

#[derive(Debug)]
pub enum AdminError {
    SpawnFailed {
        binary: PathBuf,
        source: std::io::Error,
    },
    InvalidOutput(String),
    Rejected(String),
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SpawnFailed { binary, source } => {
                write!(f, "Failed to invoke {}: {source}", binary.display())
            }
            Self::InvalidOutput(msg) => write!(f, "Invalid helper response: {msg}"),
            Self::Rejected(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for AdminError {}

#[derive(Debug, Clone)]
pub struct VpndAdmin {
    admin_bin: PathBuf,
    master_bin: PathBuf,
    setup_bin: PathBuf,
    run_bin: PathBuf,
    pkexec_bin: PathBuf,
}

impl Default for VpndAdmin {
    fn default() -> Self {
        Self {
            admin_bin: resolve_system_bin("vpn-admin"),
            master_bin: resolve_system_bin("vpn-master"),
            setup_bin: resolve_system_bin("vpn-setup"),
            run_bin: resolve_system_bin("vpn-run"),
            pkexec_bin: resolve_pkexec_bin(),
        }
    }
}

impl VpndAdmin {
    pub fn with_binary(binary: impl Into<PathBuf>) -> Self {
        Self {
            admin_bin: binary.into(),
            ..Self::default()
        }
    }

    pub fn with_binaries(
        admin_bin: impl Into<PathBuf>,
        master_bin: impl Into<PathBuf>,
        pkexec_bin: impl Into<PathBuf>,
    ) -> Self {
        Self {
            admin_bin: admin_bin.into(),
            master_bin: master_bin.into(),
            setup_bin: resolve_system_bin("vpn-setup"),
            run_bin: resolve_system_bin("vpn-run"),
            pkexec_bin: pkexec_bin.into(),
        }
    }

    pub fn with_setup_binary(mut self, setup_bin: impl Into<PathBuf>) -> Self {
        self.setup_bin = setup_bin.into();
        self
    }

    pub fn with_run_binary(mut self, run_bin: impl Into<PathBuf>) -> Self {
        self.run_bin = run_bin.into();
        self
    }

    /// Invokes `/usr/local/bin/vpn-admin validate-profile --file <path>` directly
    /// as the unprivileged user so raw WireGuard PrivateKey/PresharedKey bytes
    /// never enter the GUI process.
    pub fn validate_profile_file(
        &self,
        file_path: &Path,
        target_name: Option<&str>,
    ) -> Result<ValidateProfileResult, AdminError> {
        let mut cmd = Command::new(&self.admin_bin);
        cmd.arg("validate-profile").arg("--file").arg(file_path);
        if let Some(name) = target_name.map(str::trim).filter(|s| !s.is_empty()) {
            cmd.arg("--name").arg(name);
        }
        let output = cmd.output().map_err(|source| AdminError::SpawnFailed {
            binary: self.admin_bin.clone(),
            source,
        })?;
        parse_admin_json(&output)
    }

    /// Invokes `pkexec /usr/local/bin/vpn-admin import-profile --name <name> --file <path> [--overwrite]`.
    pub fn import_profile_file(
        &self,
        name: &str,
        file_path: &Path,
        overwrite: bool,
    ) -> Result<ImportProfileResult, AdminError> {
        let valid_name = validate_profile_name(name).map_err(|e| AdminError::Rejected(e.0))?;
        let mut args: Vec<String> = vec![
            self.admin_bin.display().to_string(),
            "import-profile".to_owned(),
            "--name".to_owned(),
            valid_name,
            "--file".to_owned(),
            file_path.display().to_string(),
        ];
        if overwrite {
            args.push("--overwrite".to_owned());
        }
        let output = self.run_pkexec(&args, None)?;
        parse_admin_json(&output)
    }

    /// Invokes `pkexec <prefix>/bin/vpn-admin reresolve-endpoint --name <name>`.
    pub fn reresolve_endpoint(&self, name: &str) -> Result<ReresolveEndpointResult, AdminError> {
        let valid_name = validate_profile_name(name).map_err(|e| AdminError::Rejected(e.0))?;
        let args = vec![
            self.admin_bin.display().to_string(),
            "reresolve-endpoint".to_owned(),
            "--name".to_owned(),
            valid_name,
        ];
        let output = self.run_pkexec(&args, None)?;
        parse_admin_json(&output)
    }

    /// Invokes `pkexec <prefix>/bin/vpn-admin apply-presets --preset <id> ... [--restart]`.
    pub fn apply_presets(
        &self,
        presets: &[&str],
        restart: bool,
    ) -> Result<ApplyPresetsResult, AdminError> {
        if presets.is_empty() {
            return Err(AdminError::Rejected(
                "At least one preset ID is required".to_owned(),
            ));
        }
        let mut args = vec![
            self.admin_bin.display().to_string(),
            "apply-presets".to_owned(),
        ];
        for preset in presets {
            let clean = preset.trim();
            if clean.is_empty() {
                continue;
            }
            args.push("--preset".to_owned());
            args.push(clean.to_owned());
        }
        if restart {
            args.push("--restart".to_owned());
        }
        let output = self.run_pkexec(&args, None)?;
        parse_admin_json(&output)
    }

    /// Invokes `pkexec <prefix>/bin/vpn-setup activate [--allow-no-profiles]`.
    pub fn activate_system(
        &self,
        allow_no_profiles: bool,
    ) -> Result<SetupCommandResult, AdminError> {
        let mut args = vec![self.setup_bin.display().to_string(), "activate".to_owned()];
        if allow_no_profiles {
            args.push("--allow-no-profiles".to_owned());
        }
        let output = self.run_pkexec(&args, None)?;
        parse_setup_output(&output, true)
    }

    /// Invokes `pkexec <prefix>/bin/vpn-setup deactivate [--stop-apps]`.
    pub fn deactivate_system(&self, stop_apps: bool) -> Result<SetupCommandResult, AdminError> {
        let mut args = vec![
            self.setup_bin.display().to_string(),
            "deactivate".to_owned(),
        ];
        if stop_apps {
            args.push("--stop-apps".to_owned());
        }
        let output = self.run_pkexec(&args, None)?;
        parse_setup_output(&output, false)
    }

    /// Launches the resolved terminal inside Direct Internet via `vpn-run --route direct -- <term>`.
    pub fn launch_direct_shell(&self, config_terminal: &str) -> Result<String, AdminError> {
        let term_argv = resolve_direct_terminal(config_terminal)?;
        let label = term_argv.join(" ");
        let mut cmd = Command::new(&self.run_bin);
        cmd.arg("--route")
            .arg("direct")
            .arg("--")
            .args(&term_argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn().map_err(|source| AdminError::SpawnFailed {
            binary: self.run_bin.clone(),
            source,
        })?;
        Ok(label)
    }

    /// Invokes `pkexec /usr/local/bin/vpn-admin remove-profile --name <name>`.
    pub fn remove_profile(&self, name: &str) -> Result<RemoveProfileResult, AdminError> {
        let valid_name = validate_profile_name(name).map_err(|e| AdminError::Rejected(e.0))?;
        let args = vec![
            self.admin_bin.display().to_string(),
            "remove-profile".to_owned(),
            "--name".to_owned(),
            valid_name,
        ];
        let output = self.run_pkexec(&args, None)?;
        parse_admin_json(&output)
    }

    /// Validates client-side and invokes `pkexec /usr/local/bin/vpn-admin write-config --stdin`.
    pub fn write_config(&self, cfg: &VpndConfig) -> Result<WriteConfigResult, AdminError> {
        let normalized = cfg
            .validate_and_normalize()
            .map_err(|e| AdminError::Rejected(e.0))?;
        let payload = serde_json::to_vec_pretty(&normalized)
            .map_err(|e| AdminError::Rejected(format!("JSON encode error: {e}")))?;
        let args = vec![
            self.admin_bin.display().to_string(),
            "write-config".to_owned(),
            "--stdin".to_owned(),
        ];
        let output = self.run_pkexec(&args, Some(&payload))?;
        parse_admin_json(&output)
    }

    /// Validates client-side and invokes `pkexec /usr/local/bin/vpn-admin write-autostart --stdin`.
    pub fn write_autostart(
        &self,
        entries: &BTreeMap<String, String>,
        available_profiles: &[String],
    ) -> Result<WriteAutostartResult, AdminError> {
        let validated = validate_autostart_map(entries, available_profiles)
            .map_err(|e| AdminError::Rejected(e.0))?;
        let payload = serde_json::to_vec_pretty(&validated)
            .map_err(|e| AdminError::Rejected(format!("JSON encode error: {e}")))?;
        let args = vec![
            self.admin_bin.display().to_string(),
            "write-autostart".to_owned(),
            "--stdin".to_owned(),
        ];
        let output = self.run_pkexec(&args, Some(&payload))?;
        parse_admin_json(&output)
    }

    /// Invokes `pkexec /usr/local/bin/vpn-admin resync-desktop`.
    pub fn resync_desktop(&self) -> Result<ResyncDesktopResult, AdminError> {
        let args = vec![
            self.admin_bin.display().to_string(),
            "resync-desktop".to_owned(),
        ];
        let output = self.run_pkexec(&args, None)?;
        parse_admin_json(&output)
    }

    /// Invokes `pkexec /usr/local/bin/vpn-admin set-service-policy --unit <unit> --policy <policy> [--restart]`.
    pub fn set_service_policy(
        &self,
        unit: &str,
        policy: &str,
        restart: bool,
    ) -> Result<ServicePolicyResult, AdminError> {
        let (valid_unit, pol) =
            validate_service_policy(unit, policy).map_err(|e| AdminError::Rejected(e.0))?;
        let mut args = vec![
            self.admin_bin.display().to_string(),
            "set-service-policy".to_owned(),
            "--unit".to_owned(),
            valid_unit,
            "--policy".to_owned(),
            pol,
        ];
        if restart {
            args.push("--restart".to_owned());
        }
        let output = self.run_pkexec(&args, None)?;
        parse_admin_json(&output)
    }

    /// Invokes `pkexec /usr/local/bin/vpn-admin remove-service-policy --unit <unit> [--restart]`.
    pub fn remove_service_policy(
        &self,
        unit: &str,
        restart: bool,
    ) -> Result<ServicePolicyResult, AdminError> {
        let valid_unit = validate_service_unit_name(unit).map_err(|e| AdminError::Rejected(e.0))?;
        let mut args = vec![
            self.admin_bin.display().to_string(),
            "remove-service-policy".to_owned(),
            "--unit".to_owned(),
            valid_unit,
        ];
        if restart {
            args.push("--restart".to_owned());
        }
        let output = self.run_pkexec(&args, None)?;
        parse_admin_json(&output)
    }

    /// Invokes `pkexec /usr/local/bin/vpn-admin restart-service --unit <unit>`.
    pub fn restart_service(&self, unit: &str) -> Result<RestartServiceResult, AdminError> {
        let valid_unit = validate_service_unit_name(unit).map_err(|e| AdminError::Rejected(e.0))?;
        let args = vec![
            self.admin_bin.display().to_string(),
            "restart-service".to_owned(),
            "--unit".to_owned(),
            valid_unit,
        ];
        let output = self.run_pkexec(&args, None)?;
        parse_admin_json(&output)
    }

    /// Invokes `pkexec /usr/local/bin/vpn-master [on|off]`.
    pub fn set_master(&self, enable: bool) -> Result<MasterCommandResult, AdminError> {
        let act = if enable { "on" } else { "off" };
        let args = vec![self.master_bin.display().to_string(), act.to_owned()];
        let output = self.run_pkexec(&args, None)?;
        let code = output.status.code();
        let stdout = redact_key_lines(String::from_utf8_lossy(&output.stdout).trim());
        let stderr = redact_key_lines(String::from_utf8_lossy(&output.stderr).trim());
        let combined = if !stderr.is_empty() && !stdout.is_empty() {
            format!("{stdout}\n{stderr}")
        } else if !stderr.is_empty() {
            stderr
        } else {
            stdout
        };

        if code == Some(126) {
            return Err(AdminError::Rejected(
                "Polkit authentication was cancelled by user.".to_owned(),
            ));
        }
        if code == Some(127) && combined.is_empty() {
            return Err(AdminError::Rejected(
                "Polkit authentication failed or no authentication agent is running.".to_owned(),
            ));
        }
        if code == Some(0) {
            return Ok(MasterCommandResult {
                enabled: enable,
                partial_nic_restore: false,
                message: if combined.is_empty() {
                    format!("VPN Master {}", act.to_ascii_uppercase())
                } else {
                    combined
                },
            });
        }
        if code == Some(3) {
            return Ok(MasterCommandResult {
                enabled: enable,
                partial_nic_restore: true,
                message: if combined.is_empty() {
                    "NIC restore incomplete — click Retry Master ON".to_owned()
                } else {
                    combined
                },
            });
        }
        if code == Some(4) {
            return Err(AdminError::Rejected(if combined.is_empty() {
                "VPN Master busy: another transition is already in progress.".to_owned()
            } else {
                combined
            }));
        }
        Err(AdminError::Rejected(if combined.is_empty() {
            format!("vpn-master {act} failed with status {}", output.status)
        } else {
            combined
        }))
    }

    pub fn validate_app_id(raw: &str) -> Result<String, AdminError> {
        validate_app_id(raw).map_err(|e| AdminError::Rejected(e.0))
    }

    fn run_pkexec(
        &self,
        args: &[String],
        stdin_bytes: Option<&[u8]>,
    ) -> Result<Output, AdminError> {
        let mut cmd = Command::new(&self.pkexec_bin);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().map_err(|source| AdminError::SpawnFailed {
            binary: self.pkexec_bin.clone(),
            source,
        })?;
        if let Some(bytes) = stdin_bytes
            && let Some(mut child_stdin) = child.stdin.take()
        {
            child_stdin
                .write_all(bytes)
                .map_err(|source| AdminError::SpawnFailed {
                    binary: self.pkexec_bin.clone(),
                    source,
                })?;
        }
        child
            .wait_with_output()
            .map_err(|source| AdminError::SpawnFailed {
                binary: self.pkexec_bin.clone(),
                source,
            })
    }
}

trait HasAdminOkError {
    fn ok(&self) -> bool;
    fn error(&self) -> Option<&str>;
}

impl HasAdminOkError for ValidateProfileResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl HasAdminOkError for ImportProfileResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl HasAdminOkError for RemoveProfileResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl HasAdminOkError for WriteConfigResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl HasAdminOkError for WriteAutostartResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl HasAdminOkError for ResyncDesktopResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl HasAdminOkError for ServicePolicyResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl HasAdminOkError for RestartServiceResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl HasAdminOkError for ReresolveEndpointResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl HasAdminOkError for ApplyPresetsResult {
    fn ok(&self) -> bool {
        self.ok
    }
    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

fn parse_setup_output(output: &Output, activating: bool) -> Result<SetupCommandResult, AdminError> {
    let code = output.status.code();
    let stdout = redact_key_lines(String::from_utf8_lossy(&output.stdout).trim());
    let stderr = redact_key_lines(String::from_utf8_lossy(&output.stderr).trim());
    let combined = if !stderr.is_empty() && !stdout.is_empty() {
        format!("{stdout}\n{stderr}")
    } else if !stderr.is_empty() {
        stderr
    } else {
        stdout
    };

    if code == Some(126) {
        return Err(AdminError::Rejected(
            "Polkit authentication was cancelled by user.".to_owned(),
        ));
    }
    if code == Some(127) && combined.is_empty() {
        return Err(AdminError::Rejected(
            "Polkit authentication failed or no authentication agent is running.".to_owned(),
        ));
    }
    if output.status.success() {
        return Ok(SetupCommandResult {
            activated: activating,
            message: if combined.is_empty() {
                if activating {
                    "System activated cleanly".to_owned()
                } else {
                    "System deactivated cleanly".to_owned()
                }
            } else {
                combined
            },
        });
    }
    Err(AdminError::Rejected(if combined.is_empty() {
        format!("vpn-setup exited with status {}", output.status)
    } else {
        combined
    }))
}

fn binary_exists_on_path(bin_name: &str) -> bool {
    let p = Path::new(bin_name);
    if p.is_absolute() {
        return p.is_file();
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin_name);
        if cand.is_file() {
            return true;
        }
    }
    false
}

/// Resolves the terminal command for Open Direct Shell: `$TERMINAL` first, then the documented fallback order.
pub fn resolve_direct_terminal_with<F>(
    env_terminal: Option<&str>,
    config_terminal: &str,
    mut bin_exists: F,
) -> Result<Vec<String>, AdminError>
where
    F: FnMut(&str) -> bool,
{
    if let Some(raw_env) = env_terminal
        && let Ok(spec) = validate_terminal_spec(raw_env)
        && !spec.is_empty()
    {
        let tokens: Vec<String> = spec.split_whitespace().map(str::to_owned).collect();
        if let Some(bin) = tokens.first()
            && bin_exists(bin)
        {
            return Ok(tokens);
        }
    }

    for cand in DIRECT_TERMINAL_FALLBACKS {
        if bin_exists(cand) {
            return Ok(vec![(*cand).to_owned()]);
        }
    }

    if let Ok(spec) = validate_terminal_spec(config_terminal)
        && !spec.is_empty()
    {
        let tokens: Vec<String> = spec.split_whitespace().map(str::to_owned).collect();
        if let Some(bin) = tokens.first()
            && bin_exists(bin)
        {
            return Ok(tokens);
        }
    }

    Err(AdminError::Rejected(format!(
        "No supported terminal emulator found (checked $TERMINAL and {})",
        DIRECT_TERMINAL_FALLBACKS.join(", ")
    )))
}

pub fn resolve_direct_terminal(config_terminal: &str) -> Result<Vec<String>, AdminError> {
    let env_term = std::env::var("TERMINAL").ok();
    resolve_direct_terminal_with(env_term.as_deref(), config_terminal, binary_exists_on_path)
}

/// Best-effort CLI clipboard fallback (`wl-copy` / `xclip` / `xsel`) paired with Slint clipboard.
pub fn copy_text_cli_fallback(text: &str) -> bool {
    let candidates: Vec<(&str, Vec<&str>)> = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        vec![
            ("wl-copy", Vec::new()),
            ("xclip", vec!["-selection", "clipboard"]),
            ("xsel", vec!["--clipboard", "--input"]),
        ]
    } else {
        vec![
            ("xclip", vec!["-selection", "clipboard"]),
            ("xsel", vec!["--clipboard", "--input"]),
            ("wl-copy", Vec::new()),
        ]
    };

    for (bin, args) in candidates {
        if !binary_exists_on_path(bin) {
            continue;
        }
        let Ok(mut child) = Command::new(bin)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        if let Ok(status) = child.wait()
            && status.success()
        {
            return true;
        }
    }
    false
}

fn parse_admin_json<T>(output: &Output) -> Result<T, AdminError>
where
    T: serde::de::DeserializeOwned + HasAdminOkError,
{
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let code = output.status.code();

    if stdout.trim().is_empty() {
        if code == Some(126) {
            return Err(AdminError::Rejected(
                "Polkit authentication was cancelled by user.".to_owned(),
            ));
        }
        if code == Some(127) && stderr.trim().is_empty() {
            return Err(AdminError::Rejected(
                "Polkit authentication failed or no authentication agent is running.".to_owned(),
            ));
        }
        let err_txt = redact_key_lines(stderr.trim());
        return Err(AdminError::Rejected(if err_txt.is_empty() {
            format!("Helper exited with status {}", output.status)
        } else {
            err_txt
        }));
    }

    let parsed: T = serde_json::from_str(&stdout).map_err(|e| {
        AdminError::InvalidOutput(format!("{e}: {}", redact_key_lines(stdout.trim())))
    })?;
    if !parsed.ok() || !output.status.success() {
        let msg = parsed
            .error()
            .map(redact_key_lines)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Helper failed (status {})", output.status));
        return Err(AdminError::Rejected(msg));
    }
    Ok(parsed)
}

/// Defense-in-depth scrubbing in case any external error line mentions key syntax.
pub fn redact_key_lines(input: &str) -> String {
    input
        .lines()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            if lower.contains("privatekey") || lower.contains("presharedkey") {
                if let Some((lhs, _)) = line.split_once('=') {
                    format!("{}= [REDACTED]", lhs.trim_end())
                } else {
                    "[REDACTED KEY LINE]".to_owned()
                }
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn redacts_secret_key_lines() {
        let scrubbed = redact_key_lines("PrivateKey = SECRET123\nok line\nPresharedKey=PSK456");
        assert!(!scrubbed.contains("SECRET123"));
        assert!(!scrubbed.contains("PSK456"));
        assert!(scrubbed.contains("ok line"));
        assert!(scrubbed.contains("[REDACTED]"));
    }

    #[test]
    fn invokes_pkexec_mock_for_config_and_master() {
        let dir = std::env::temp_dir().join(format!("vpnd-core-admin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fake_pkexec = dir.join("fake-pkexec.sh");
        std::fs::write(
            &fake_pkexec,
            r#"#!/bin/sh
target="$1"
shift
exec "$target" "$@"
"#,
        )
        .unwrap();
        let fake_admin = dir.join("fake-admin.py");
        std::fs::write(
            &fake_admin,
            r#"#!/usr/bin/env python3
import json, sys
cmd = sys.argv[1]
if cmd == "write-config":
    data = json.loads(sys.stdin.read())
    print(json.dumps({"ok": True, "config": data, "daemon_active": True, "reloaded": True}))
elif cmd == "resync-desktop":
    print(json.dumps({"ok": True, "desktop_synced": True}))
elif cmd == "set-service-policy":
    print(json.dumps({"ok": True, "unit": sys.argv[3], "policy": sys.argv[5], "services": {sys.argv[3]: sys.argv[5]}, "restarted": "--restart" in sys.argv, "daemon_active": True, "reloaded": True}))
elif cmd == "restart-service":
    print(json.dumps({"ok": True, "unit": sys.argv[3], "restarted": True}))
else:
    print(json.dumps({"ok": False, "error": f"unexpected {cmd}"}))
    sys.exit(1)
"#,
        )
        .unwrap();
        let fake_master = dir.join("fake-master.sh");
        std::fs::write(
            &fake_master,
            r#"#!/bin/sh
if [ "$1" = "on" ]; then
  echo "VPN Master: ON (default-deny verified)"
  exit 0
fi
exit 3
"#,
        )
        .unwrap();

        for p in [&fake_pkexec, &fake_admin, &fake_master] {
            let mut perm = std::fs::metadata(p).unwrap().permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(p, perm).unwrap();
        }

        let admin = VpndAdmin::with_binaries(&fake_admin, &fake_master, &fake_pkexec);
        let cfg = VpndConfig::default();
        let wres = admin.write_config(&cfg).unwrap();
        assert!(wres.reloaded);
        assert_eq!(wres.config, cfg);

        let rres = admin.resync_desktop().unwrap();
        assert!(rres.desktop_synced);

        let sres = admin.set_service_policy("immich", "direct", true).unwrap();
        assert_eq!(sres.unit, "immich.service");
        assert_eq!(sres.policy, "direct");
        assert!(sres.restarted);

        let rsres = admin.restart_service("immich").unwrap();
        assert!(rsres.restarted);

        assert!(
            admin
                .set_service_policy("NetworkManager.service", "direct", false)
                .is_err()
        );
        // Option A: external units accept direct/block but reject global/VPN routes
        assert!(
            admin
                .set_service_policy("docker.service", "direct", false)
                .is_ok()
        );
        assert!(
            admin
                .set_service_policy("docker.service", "global", false)
                .is_err()
        );

        let term_env = resolve_direct_terminal_with(Some("wezterm start"), "", |b| {
            matches!(b, "wezterm" | "kitty")
        })
        .unwrap();
        assert_eq!(term_env, vec!["wezterm", "start"]);

        let term_fb = resolve_direct_terminal_with(Some("missing-term"), "", |b| {
            matches!(b, "foot" | "xterm")
        })
        .unwrap();
        assert_eq!(term_fb, vec!["foot"]);

        let m_on = admin.set_master(true).unwrap();
        assert!(m_on.enabled);
        assert!(!m_on.partial_nic_restore);

        let m_off = admin.set_master(false).unwrap();
        assert!(m_off.partial_nic_restore);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
