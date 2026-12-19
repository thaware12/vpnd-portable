use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const RUN_DIR_PATH: &str = "/run/vpnd";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterStateKind {
    On,
    OffBypass,
    NotActivated,
    Transitioning,
    Degraded,
    Untrusted,
}

impl MasterStateKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::On => "ON",
            Self::OffBypass => "OFF (Bypass)",
            Self::NotActivated => "Not Activated",
            Self::Transitioning => "TRANSITIONING",
            Self::Degraded => "DEGRADED",
            Self::Untrusted => "UNTRUSTED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterSnapshot {
    pub kind: MasterStateKind,
    pub raw_state: String,
    pub reason: String,
    pub bypass_exists: bool,
    pub pending_disabled_nics: Vec<String>,
    pub ts: Option<u64>,
    pub pid: Option<u32>,
}

impl Default for MasterSnapshot {
    fn default() -> Self {
        Self {
            kind: MasterStateKind::On,
            raw_state: "on".to_owned(),
            reason: "boot-default".to_owned(),
            bypass_exists: false,
            pending_disabled_nics: Vec::new(),
            ts: None,
            pid: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawMasterFile {
    state: Option<String>,
    #[serde(default)]
    reason: String,
    ts: Option<u64>,
    pid: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct RawNicsFile {
    #[serde(default)]
    interfaces: Vec<String>,
}

fn read_trusted_regular(path: &Path, require_root_owner: bool) -> Result<Option<String>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("Cannot inspect {}: {err}", path.display())),
    };
    if !meta.file_type().is_file() {
        return Err(format!("Untrusted non-regular file: {}", path.display()));
    }
    if require_root_owner && meta.uid() != 0 {
        return Err(format!("Untrusted file ownership on {}", path.display()));
    }
    fs::read_to_string(path)
        .map(Some)
        .map_err(|err| format!("Unreadable {}: {err}", path.display()))
}

pub fn read_master_snapshot() -> MasterSnapshot {
    let activated = crate::rpc::probe_system_activation_state().activated;
    read_master_snapshot_with_activation(Path::new(RUN_DIR_PATH), true, activated)
}

pub fn read_master_snapshot_at(run_dir: &Path, require_root_owner: bool) -> MasterSnapshot {
    read_master_snapshot_with_activation(run_dir, require_root_owner, true)
}

pub fn read_master_snapshot_with_activation(
    run_dir: &Path,
    require_root_owner: bool,
    system_activated: bool,
) -> MasterSnapshot {
    let master_path = run_dir.join("master-state");
    let bypass_path = run_dir.join("bypass");
    let nics_path = run_dir.join("disabled-nics.json");

    let bypass_exists = matches!(
        read_trusted_regular(&bypass_path, require_root_owner),
        Ok(Some(_))
    );
    let bypass_raw_exists = fs::symlink_metadata(&bypass_path).is_ok();

    let mut pending_disabled_nics = Vec::new();
    if let Ok(Some(nic_txt)) = read_trusted_regular(&nics_path, require_root_owner)
        && let Ok(parsed) = serde_json::from_str::<RawNicsFile>(&nic_txt)
    {
        let unique: BTreeSet<String> = parsed
            .interfaces
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect();
        pending_disabled_nics = unique.into_iter().collect();
    }

    match read_trusted_regular(&master_path, require_root_owner) {
        Ok(None) => {
            if bypass_raw_exists {
                MasterSnapshot {
                    kind: MasterStateKind::Degraded,
                    raw_state: "degraded".to_owned(),
                    reason: "Bypass marker present without master-state".to_owned(),
                    bypass_exists,
                    pending_disabled_nics,
                    ts: None,
                    pid: None,
                }
            } else if !system_activated {
                MasterSnapshot {
                    kind: MasterStateKind::NotActivated,
                    raw_state: "inactive".to_owned(),
                    reason:
                        "Not activated yet — click Activate System or run sudo vpn-setup activate"
                            .to_owned(),
                    bypass_exists: false,
                    pending_disabled_nics,
                    ts: None,
                    pid: None,
                }
            } else {
                MasterSnapshot {
                    kind: MasterStateKind::On,
                    raw_state: "on".to_owned(),
                    reason: "boot-default".to_owned(),
                    bypass_exists: false,
                    pending_disabled_nics,
                    ts: None,
                    pid: None,
                }
            }
        }
        Ok(Some(text)) => match serde_json::from_str::<RawMasterFile>(&text) {
            Ok(parsed) => match parsed.state.as_deref() {
                Some("on") => MasterSnapshot {
                    kind: MasterStateKind::On,
                    raw_state: "on".to_owned(),
                    reason: parsed.reason,
                    bypass_exists,
                    pending_disabled_nics,
                    ts: parsed.ts,
                    pid: parsed.pid,
                },
                Some("off") => MasterSnapshot {
                    kind: if bypass_exists {
                        MasterStateKind::OffBypass
                    } else {
                        MasterStateKind::Degraded
                    },
                    raw_state: if bypass_exists { "off" } else { "degraded" }.to_owned(),
                    reason: if bypass_exists {
                        parsed.reason
                    } else {
                        "Master state is OFF but /run/vpnd/bypass marker is missing".to_owned()
                    },
                    bypass_exists,
                    pending_disabled_nics,
                    ts: parsed.ts,
                    pid: parsed.pid,
                },
                Some("transitioning") => MasterSnapshot {
                    kind: MasterStateKind::Transitioning,
                    raw_state: "transitioning".to_owned(),
                    reason: parsed.reason,
                    bypass_exists,
                    pending_disabled_nics,
                    ts: parsed.ts,
                    pid: parsed.pid,
                },
                Some("degraded") => MasterSnapshot {
                    kind: MasterStateKind::Degraded,
                    raw_state: "degraded".to_owned(),
                    reason: parsed.reason,
                    bypass_exists,
                    pending_disabled_nics,
                    ts: parsed.ts,
                    pid: parsed.pid,
                },
                _ => MasterSnapshot {
                    kind: MasterStateKind::Degraded,
                    raw_state: "degraded".to_owned(),
                    reason: "Malformed /run/vpnd/master-state payload".to_owned(),
                    bypass_exists,
                    pending_disabled_nics,
                    ts: parsed.ts,
                    pid: parsed.pid,
                },
            },
            Err(err) => MasterSnapshot {
                kind: MasterStateKind::Degraded,
                raw_state: "degraded".to_owned(),
                reason: format!("Unreadable master-state JSON: {err}"),
                bypass_exists,
                pending_disabled_nics,
                ts: None,
                pid: None,
            },
        },
        Err(reason) => MasterSnapshot {
            kind: MasterStateKind::Untrusted,
            raw_state: "untrusted".to_owned(),
            reason,
            bypass_exists,
            pending_disabled_nics,
            ts: None,
            pid: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_master_off_degraded_and_nics() {
        let dir = std::env::temp_dir().join(format!("vpnd-core-master-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Empty -> boot-default ON
        let s0 = read_master_snapshot_at(&dir, false);
        assert_eq!(s0.kind, MasterStateKind::On);

        // Bypass without master-state -> Degraded
        fs::write(dir.join("bypass"), "off\n").unwrap();
        let s1 = read_master_snapshot_at(&dir, false);
        assert_eq!(s1.kind, MasterStateKind::Degraded);

        // Proper OFF + bypass
        fs::write(
            dir.join("master-state"),
            r#"{"state":"off","reason":"explicit bypass verified","ts":100,"pid":42}"#,
        )
        .unwrap();
        let s2 = read_master_snapshot_at(&dir, false);
        assert_eq!(s2.kind, MasterStateKind::OffBypass);
        assert!(s2.bypass_exists);
        assert_eq!(s2.pid, Some(42));

        // Pending disabled NICs
        fs::write(
            dir.join("disabled-nics.json"),
            r#"{"interfaces":["wlan0","eth0","wlan0"]}"#,
        )
        .unwrap();
        let s3 = read_master_snapshot_at(&dir, false);
        assert_eq!(s3.pending_disabled_nics, vec!["eth0", "wlan0"]);

        let _ = fs::remove_dir_all(&dir);
    }
}
