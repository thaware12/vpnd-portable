use crate::config::SKIP_SYSTEM_APP_IDS;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const MARKER_SYS: &str = "# Managed-by: vpnd-desktop-sync";
const MARKER_USER: &str = "# Managed-by: vpnd-desktop-sync-user";
const MARKER_AUTO_DISABLED: &str = "# Managed-by: vpnd-autostart-disabled";
const MARKER_USER_AUTO_DISABLED: &str = "# Managed-by: vpnd-user-autostart-disabled";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopAppEntry {
    pub app_id: String,
    pub name: String,
    pub comment: String,
    pub exec: String,
    pub is_terminal: bool,
    pub is_flatpak: bool,
    pub is_appimage: bool,
    pub is_wrapped: bool,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartDesktopEntry {
    pub app_id: String,
    pub name: String,
    pub source: String,
}

#[derive(Debug, Default)]
struct ParsedDesktop {
    entry_type: String,
    name: String,
    comment: String,
    exec: String,
    terminal: bool,
    no_display: bool,
    hidden: bool,
    has_sync_marker: bool,
    has_auto_disabled_marker: bool,
}

fn parse_desktop_text(text: &str) -> ParsedDesktop {
    let mut parsed = ParsedDesktop::default();
    let mut in_main_section = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line == MARKER_SYS || line == MARKER_USER {
            parsed.has_sync_marker = true;
            continue;
        }
        if line == MARKER_AUTO_DISABLED || line == MARKER_USER_AUTO_DISABLED {
            parsed.has_auto_disabled_marker = true;
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_main_section = line == "[Desktop Entry]";
            continue;
        }
        if !in_main_section {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "Type" => parsed.entry_type = val.to_owned(),
            "Name" if parsed.name.is_empty() => parsed.name = val.to_owned(),
            "Comment" | "GenericName" if parsed.comment.is_empty() => {
                parsed.comment = val.to_owned();
            }
            "Exec" if parsed.exec.is_empty() => parsed.exec = val.to_owned(),
            "Terminal" => parsed.terminal = val.eq_ignore_ascii_case("true"),
            "NoDisplay" => parsed.no_display = val.eq_ignore_ascii_case("true"),
            "Hidden" => parsed.hidden = val.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    parsed
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

fn config_home_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(xdg));
    }
    user_home_dir().map(|h| h.join(".config"))
}

fn data_home_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(xdg));
    }
    user_home_dir().map(|h| h.join(".local/share"))
}

pub fn discover_desktop_apps() -> Vec<DesktopAppEntry> {
    let data_home = data_home_dir();
    let user_app_dir = data_home
        .as_ref()
        .map(|d| d.join("applications"))
        .unwrap_or_else(|| PathBuf::from("/nonexistent"));
    let user_flatpak_dir = data_home
        .as_ref()
        .map(|d| d.join("flatpak/exports/share/applications"));

    let mut sys_dirs: Vec<(PathBuf, &str)> = vec![
        (PathBuf::from("/usr/share/applications"), "System"),
        (PathBuf::from("/usr/local/share/applications"), "Local"),
        (
            PathBuf::from("/var/lib/flatpak/exports/share/applications"),
            "Flatpak",
        ),
    ];
    if let Some(uf) = user_flatpak_dir {
        sys_dirs.push((uf, "Flatpak"));
    }

    let refs: Vec<(&Path, &str)> = sys_dirs
        .iter()
        .map(|(p, label)| (p.as_path(), *label))
        .collect();
    discover_desktop_apps_from(&user_app_dir, &refs)
}

pub fn discover_desktop_apps_from(
    user_app_dir: &Path,
    system_app_dirs: &[(&Path, &str)],
) -> Vec<DesktopAppEntry> {
    let mut by_id: BTreeMap<String, DesktopAppEntry> = BTreeMap::new();

    for (dir, source_label) in system_app_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if SKIP_SYSTEM_APP_IDS.contains(&stem) {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let parsed = parse_desktop_text(&text);
            if parsed.entry_type != "Application" || parsed.no_display || parsed.hidden {
                continue;
            }
            let is_flatpak = *source_label == "Flatpak" || parsed.exec.contains("flatpak run");
            let is_appimage = parsed.exec.to_ascii_lowercase().contains(".appimage");
            by_id.insert(
                stem.to_owned(),
                DesktopAppEntry {
                    app_id: stem.to_owned(),
                    name: if parsed.name.is_empty() {
                        stem.to_owned()
                    } else {
                        parsed.name
                    },
                    comment: parsed.comment,
                    exec: parsed.exec,
                    is_terminal: parsed.terminal,
                    is_flatpak,
                    is_appimage,
                    is_wrapped: false,
                    source: (*source_label).to_owned(),
                },
            );
        }
    }

    if let Ok(entries) = fs::read_dir(user_app_dir) {
        for ent in entries.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if SKIP_SYSTEM_APP_IDS.contains(&stem) {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let parsed = parse_desktop_text(&text);
            if parsed.no_display || parsed.hidden {
                by_id.remove(stem);
                continue;
            }
            if parsed.entry_type != "Application" {
                continue;
            }
            let wrapped = parsed.has_sync_marker
                || parsed.exec.starts_with("/usr/local/bin/vpn-run ")
                || parsed.exec.starts_with("/usr/bin/vpn-run ");

            if let Some(existing) = by_id.get_mut(stem) {
                existing.is_wrapped = wrapped;
                if !parsed.name.is_empty() {
                    existing.name = parsed.name;
                }
                if !parsed.exec.is_empty() {
                    existing.exec = parsed.exec;
                    if existing.exec.to_ascii_lowercase().contains(".appimage") {
                        existing.is_appimage = true;
                    }
                }
            } else {
                let is_flatpak = parsed.exec.contains("flatpak run");
                let is_appimage = parsed.exec.to_ascii_lowercase().contains(".appimage");
                by_id.insert(
                    stem.to_owned(),
                    DesktopAppEntry {
                        app_id: stem.to_owned(),
                        name: if parsed.name.is_empty() {
                            stem.to_owned()
                        } else {
                            parsed.name
                        },
                        comment: parsed.comment,
                        exec: parsed.exec,
                        is_terminal: parsed.terminal,
                        is_flatpak,
                        is_appimage,
                        is_wrapped: wrapped,
                        source: "User".to_owned(),
                    },
                );
            }
        }
    }

    let mut out: Vec<DesktopAppEntry> = by_id.into_values().collect();
    out.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.app_id.cmp(&b.app_id))
    });
    out
}

pub fn discover_autostart_apps() -> Vec<AutostartDesktopEntry> {
    let mut dirs: Vec<(PathBuf, &str)> = vec![(PathBuf::from("/etc/xdg/autostart"), "System")];
    if let Some(cfg_dir) = config_home_dir() {
        dirs.push((cfg_dir.join("autostart"), "User"));
    }
    let refs: Vec<(&Path, &str)> = dirs.iter().map(|(p, l)| (p.as_path(), *l)).collect();
    discover_autostart_apps_from(&refs)
}

pub fn discover_autostart_apps_from(dirs: &[(&Path, &str)]) -> Vec<AutostartDesktopEntry> {
    let mut by_id: BTreeMap<String, AutostartDesktopEntry> = BTreeMap::new();
    for (dir, source_label) in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if SKIP_SYSTEM_APP_IDS.contains(&stem) {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let parsed = parse_desktop_text(&text);
            if parsed.has_auto_disabled_marker && parsed.name.is_empty() {
                continue;
            }
            if parsed.entry_type != "Application" && !parsed.entry_type.is_empty() {
                continue;
            }
            by_id.insert(
                stem.to_owned(),
                AutostartDesktopEntry {
                    app_id: stem.to_owned(),
                    name: if parsed.name.is_empty() {
                        stem.to_owned()
                    } else {
                        parsed.name
                    },
                    source: (*source_label).to_owned(),
                },
            );
        }
    }
    let mut out: Vec<AutostartDesktopEntry> = by_id.into_values().collect();
    out.sort_by(|a, b| a.app_id.cmp(&b.app_id));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_wrapped_flatpak_and_skips_hidden_or_vpnd() {
        let base = std::env::temp_dir().join(format!("vpnd-core-desktop-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sys = base.join("sys");
        let flat = base.join("flatpak");
        let user = base.join("user");
        fs::create_dir_all(&sys).unwrap();
        fs::create_dir_all(&flat).unwrap();
        fs::create_dir_all(&user).unwrap();

        fs::write(
            sys.join("firefox.desktop"),
            "[Desktop Entry]\nType=Application\nName=Firefox\nExec=firefox %u\n",
        )
        .unwrap();
        fs::write(
            sys.join("hidden.desktop"),
            "[Desktop Entry]\nType=Application\nName=Hidden\nNoDisplay=true\nExec=true\n",
        )
        .unwrap();
        fs::write(
            sys.join("vpnd-manager.desktop"),
            "[Desktop Entry]\nType=Application\nName=vpnd Manager\nExec=/usr/local/bin/vpnd-manager\n",
        )
        .unwrap();
        fs::write(
            flat.join("org.example.App.desktop"),
            "[Desktop Entry]\nType=Application\nName=Example Flatpak\nExec=flatpak run org.example.App\n",
        )
        .unwrap();
        fs::write(
            user.join("firefox.desktop"),
            "# Managed-by: vpnd-desktop-sync\n[Desktop Entry]\nType=Application\nName=Firefox\nExec=/usr/local/bin/vpn-run --app-id \"firefox\" -- firefox %u\n",
        )
        .unwrap();
        fs::write(
            user.join("custom-tool.desktop"),
            "[Desktop Entry]\nType=Application\nName=My AppImage\nExec=/opt/MyTool.AppImage\n",
        )
        .unwrap();
        fs::write(
            user.join("pkg-wrapped.desktop"),
            "[Desktop Entry]\nType=Application\nName=Packaged App\nExec=/usr/bin/vpn-run --app-id \"pkg-wrapped\" -- pkg-wrapped\n",
        )
        .unwrap();

        let apps = discover_desktop_apps_from(&user, &[(&sys, "System"), (&flat, "Flatpak")]);
        let ids: Vec<&str> = apps.iter().map(|a| a.app_id.as_str()).collect();
        assert!(!ids.contains(&"hidden"));
        assert!(!ids.contains(&"vpnd-manager"));
        assert!(ids.contains(&"firefox"));
        assert!(ids.contains(&"org.example.App"));
        assert!(ids.contains(&"custom-tool"));

        let ff = apps.iter().find(|a| a.app_id == "firefox").unwrap();
        assert!(ff.is_wrapped);
        let fp = apps.iter().find(|a| a.app_id == "org.example.App").unwrap();
        assert!(fp.is_flatpak);
        assert!(!fp.is_wrapped);
        let ai = apps.iter().find(|a| a.app_id == "custom-tool").unwrap();
        assert!(ai.is_appimage);
        let pw = apps.iter().find(|a| a.app_id == "pkg-wrapped").unwrap();
        assert!(pw.is_wrapped);

        let _ = fs::remove_dir_all(&base);
    }
}
