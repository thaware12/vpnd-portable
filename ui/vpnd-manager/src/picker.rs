use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickerKind {
    OpenConf,
    OpenTheme,
    SaveTheme,
}

#[derive(Debug, Clone)]
pub enum PickOutcome {
    Selected { path: PathBuf, via: &'static str },
    Cancelled,
    UseBuiltinFallback { reason: String },
}

pub fn portal_file_chooser_available() -> bool {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return false;
    }
    Command::new("busctl")
        .args([
            "--user",
            "--quiet",
            "get-property",
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.FileChooser",
            "version",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn pick_via_portal(kind: PickerKind, start_dir: Option<&Path>) -> PickOutcome {
    if !portal_file_chooser_available() {
        return pick_via_zenity(kind, start_dir, "XDG FileChooser portal unavailable");
    }

    let mut dlg = rfd::FileDialog::new();
    if let Some(dir) = start_dir.filter(|d| d.is_dir()) {
        dlg = dlg.set_directory(dir);
    }
    let result = match kind {
        PickerKind::OpenConf => dlg
            .set_title("Select WireGuard Profile (.conf)")
            .add_filter("WireGuard Config", &["conf"])
            .pick_file(),
        PickerKind::OpenTheme => dlg
            .set_title("Import Theme Config (theme.toml)")
            .add_filter("TOML Theme", &["toml"])
            .pick_file(),
        PickerKind::SaveTheme => dlg
            .set_title("Export Theme Config (theme.toml)")
            .set_file_name("vpnd-theme.toml")
            .add_filter("TOML Theme", &["toml"])
            .save_file(),
    };

    match result {
        Some(path) => PickOutcome::Selected {
            path,
            via: "rfd xdg-portal",
        },
        None => PickOutcome::Cancelled,
    }
}

pub fn pick_via_zenity_or_builtin(kind: PickerKind, start_dir: Option<&Path>) -> PickOutcome {
    pick_via_zenity(kind, start_dir, "Fallback picker requested")
}

fn pick_via_zenity(kind: PickerKind, start_dir: Option<&Path>, reason: &str) -> PickOutcome {
    let mut cmd = Command::new("zenity");
    cmd.arg("--file-selection");
    match kind {
        PickerKind::OpenConf => {
            cmd.args([
                "--title=Select WireGuard Profile (.conf)",
                "--file-filter=*.conf",
            ]);
        }
        PickerKind::OpenTheme => {
            cmd.args([
                "--title=Import Theme Config (.toml)",
                "--file-filter=*.toml",
            ]);
        }
        PickerKind::SaveTheme => {
            cmd.args([
                "--save",
                "--confirm-overwrite",
                "--title=Export Theme Config (.toml)",
                "--file-filter=*.toml",
            ]);
            if let Some(dir) = start_dir {
                cmd.arg(format!(
                    "--filename={}",
                    dir.join("vpnd-theme.toml").display()
                ));
            }
        }
    }
    if let Some(dir) = start_dir.filter(|_| kind != PickerKind::SaveTheme) {
        cmd.arg(format!("--filename={}/", dir.display()));
    }

    match cmd.output() {
        Ok(out) if out.status.success() => {
            let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if trimmed.is_empty() {
                PickOutcome::Cancelled
            } else {
                PickOutcome::Selected {
                    path: PathBuf::from(trimmed),
                    via: "zenity fallback",
                }
            }
        }
        Ok(out) if out.status.code() == Some(1) => PickOutcome::Cancelled,
        Ok(_) | Err(_) => PickOutcome::UseBuiltinFallback {
            reason: format!("{reason}; using built-in Slint file chooser"),
        },
    }
}
