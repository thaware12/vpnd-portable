use crate::rpc::ProfileMeta;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_VPN_ADMIN_BIN: &str = "/usr/local/bin/vpn-admin";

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

#[derive(Debug)]
pub enum AdminError {
    SpawnFailed { binary: PathBuf, source: std::io::Error },
    InvalidOutput(String),
    Rejected(String),
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SpawnFailed { binary, source } => {
                write!(f, "Failed to invoke {}: {source}", binary.display())
            }
            Self::InvalidOutput(msg) => write!(f, "Invalid vpn-admin response: {msg}"),
            Self::Rejected(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for AdminError {}

#[derive(Debug, Clone)]
pub struct VpndAdmin {
    binary: PathBuf,
}

impl Default for VpndAdmin {
    fn default() -> Self {
        Self {
            binary: PathBuf::from(DEFAULT_VPN_ADMIN_BIN),
        }
    }
}

impl VpndAdmin {
    pub fn with_binary(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Invokes `/usr/local/bin/vpn-admin validate-profile --file <path>` directly
    /// as the unprivileged user so raw WireGuard PrivateKey/PresharedKey bytes
    /// never enter the GUI process.
    pub fn validate_profile_file(
        &self,
        file_path: &Path,
        target_name: Option<&str>,
    ) -> Result<ValidateProfileResult, AdminError> {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("validate-profile").arg("--file").arg(file_path);
        if let Some(name) = target_name.map(str::trim).filter(|s| !s.is_empty()) {
            cmd.arg("--name").arg(name);
        }
        let output = cmd.output().map_err(|source| AdminError::SpawnFailed {
            binary: self.binary.clone(),
            source,
        })?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stdout.trim().is_empty() {
            let err_txt = redact_key_lines(stderr.trim());
            return Err(AdminError::Rejected(if err_txt.is_empty() {
                format!("vpn-admin exited with status {}", output.status)
            } else {
                err_txt
            }));
        }

        let parsed: ValidateProfileResult = serde_json::from_str(&stdout).map_err(|e| {
            AdminError::InvalidOutput(format!("{e}: {}", redact_key_lines(stdout.trim())))
        })?;
        if !parsed.ok || !output.status.success() {
            let msg = parsed
                .error
                .as_deref()
                .map(redact_key_lines)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Validation failed (status {})", output.status));
            return Err(AdminError::Rejected(msg));
        }
        Ok(parsed)
    }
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

    #[test]
    fn redacts_secret_key_lines() {
        let scrubbed = redact_key_lines("PrivateKey = SECRET123\nok line\nPresharedKey=PSK456");
        assert!(!scrubbed.contains("SECRET123"));
        assert!(!scrubbed.contains("PSK456"));
        assert!(scrubbed.contains("ok line"));
        assert!(scrubbed.contains("[REDACTED]"));
    }
}
