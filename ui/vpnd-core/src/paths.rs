use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Root-owned system prefixes supported by vpnd-portable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallPrefix {
    /// Native distribution package prefix (`/usr`).
    Usr,
    /// Upstream `install.sh` source install prefix (`/usr/local`).
    UsrLocal,
}

impl InstallPrefix {
    pub fn root(self) -> &'static Path {
        match self {
            Self::Usr => Path::new("/usr"),
            Self::UsrLocal => Path::new("/usr/local"),
        }
    }

    pub fn bin_dir(self) -> PathBuf {
        self.root().join("bin")
    }

    pub fn lib_dir(self) -> PathBuf {
        self.root().join("lib").join("vpnd")
    }

    pub fn share_dir(self) -> PathBuf {
        self.root().join("share")
    }
}

/// Maps an executable path strictly to `/usr/local` or `/usr` without consulting CWD or `$PATH`.
pub fn prefix_from_exe_path(exe_path: &Path) -> Option<InstallPrefix> {
    if !exe_path.is_absolute() {
        return None;
    }
    // Check `/usr/local` before `/usr` because `/usr/local/...` is lexically beneath `/usr`.
    if exe_path.starts_with("/usr/local/bin") || exe_path.starts_with("/usr/local/lib/vpnd") {
        return Some(InstallPrefix::UsrLocal);
    }
    if exe_path.starts_with("/usr/bin") || exe_path.starts_with("/usr/lib/vpnd") {
        return Some(InstallPrefix::Usr);
    }
    None
}

/// Determines the current binary's system install prefix from `std::env::current_exe()`.
pub fn current_install_prefix() -> Option<InstallPrefix> {
    let exe = std::env::current_exe().ok()?;
    let resolved = fs::canonicalize(&exe).unwrap_or(exe);
    prefix_from_exe_path(&resolved)
}

fn is_valid_single_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name != "."
        && name != ".."
}

fn is_root_owned_unwritable_dir(dir: &Path) -> bool {
    match fs::metadata(dir) {
        Ok(meta) => meta.is_dir() && meta.uid() == 0 && (meta.permissions().mode() & 0o022) == 0,
        Err(_) => false,
    }
}

fn check_trusted_dir_chain(dir: &Path) -> bool {
    let mut cur = Some(dir);
    while let Some(d) = cur {
        if d == Path::new("/") {
            return true;
        }
        if !is_root_owned_unwritable_dir(d) {
            return false;
        }
        cur = d.parent();
    }
    false
}

/// Validates that `path` resides directly inside one of `allowed_bin_dirs`, has root-owned
/// non-writable parent directories, and resolves to a root-owned non-writable executable inside
/// those same trusted directories.
pub fn is_trusted_executable_in_dirs(path: &Path, allowed_bin_dirs: &[&Path]) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    if !allowed_bin_dirs.contains(&parent) {
        return false;
    }
    if !check_trusted_dir_chain(parent) {
        return false;
    }

    let Ok(sym_meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if sym_meta.uid() != 0 {
        return false;
    }

    let Ok(resolved) = fs::canonicalize(path) else {
        return false;
    };
    let Some(resolved_parent) = resolved.parent() else {
        return false;
    };
    if !allowed_bin_dirs.contains(&resolved_parent) {
        return false;
    }
    if !check_trusted_dir_chain(resolved_parent) {
        return false;
    }

    match fs::metadata(&resolved) {
        Ok(meta) => {
            let mode = meta.permissions().mode();
            meta.is_file() && meta.uid() == 0 && (mode & 0o111) != 0 && (mode & 0o022) == 0
        }
        Err(_) => false,
    }
}

/// Validates that `path` is a trusted root-owned executable under `/usr/bin` or `/usr/local/bin`.
pub fn is_trusted_system_bin(path: &Path) -> bool {
    let system_bin_dirs = [Path::new("/usr/local/bin"), Path::new("/usr/bin")];
    is_trusted_executable_in_dirs(path, &system_bin_dirs)
}

/// Candidate prefix lookup order preferring the running binary's own prefix.
pub fn ordered_prefixes_for(own: Option<InstallPrefix>) -> [InstallPrefix; 2] {
    match own {
        Some(InstallPrefix::Usr) => [InstallPrefix::Usr, InstallPrefix::UsrLocal],
        Some(InstallPrefix::UsrLocal) | None => [InstallPrefix::UsrLocal, InstallPrefix::Usr],
    }
}

/// Resolves an existing, trusted root-owned helper binary under `/usr/bin` or `/usr/local/bin`,
/// preferring `own_prefix` first.
pub fn resolve_existing_system_bin_with_prefix(
    name: &str,
    own_prefix: Option<InstallPrefix>,
) -> Option<PathBuf> {
    if !is_valid_single_name(name) {
        return None;
    }
    for prefix in ordered_prefixes_for(own_prefix) {
        let candidate = prefix.bin_dir().join(name);
        if is_trusted_system_bin(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Resolves an existing, trusted root-owned helper binary under `/usr/bin` or `/usr/local/bin`,
/// preferring the current executable's own install prefix.
pub fn resolve_existing_system_bin(name: &str) -> Option<PathBuf> {
    resolve_existing_system_bin_with_prefix(name, current_install_prefix())
}

/// Resolves a helper binary path under `/usr/bin` or `/usr/local/bin`, falling back to the
/// expected path in the current prefix (never CWD or user-writable locations).
pub fn resolve_system_bin(name: &str) -> PathBuf {
    let own = current_install_prefix();
    if let Some(found) = resolve_existing_system_bin_with_prefix(name, own) {
        return found;
    }
    let fallback_prefix = own.unwrap_or(InstallPrefix::UsrLocal);
    if is_valid_single_name(name) {
        fallback_prefix.bin_dir().join(name)
    } else {
        fallback_prefix.bin_dir()
    }
}

/// Resolves `pkexec` strictly from `/usr/bin/pkexec` (root-owned) when available,
/// otherwise falling back to `"pkexec"`.
pub fn resolve_pkexec_bin() -> PathBuf {
    let sys_pkexec = Path::new("/usr/bin/pkexec");
    if is_trusted_system_bin(sys_pkexec) {
        sys_pkexec.to_path_buf()
    } else {
        PathBuf::from("pkexec")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn maps_prefixes_without_confusing_usr_local_and_usr() {
        assert_eq!(
            prefix_from_exe_path(Path::new("/usr/bin/vpnd-manager")),
            Some(InstallPrefix::Usr)
        );
        assert_eq!(
            prefix_from_exe_path(Path::new("/usr/bin/vpnd-picker")),
            Some(InstallPrefix::Usr)
        );
        assert_eq!(
            prefix_from_exe_path(Path::new("/usr/local/bin/vpnd-manager")),
            Some(InstallPrefix::UsrLocal)
        );
        assert_eq!(
            prefix_from_exe_path(Path::new("/usr/local/lib/vpnd/vpnd.py")),
            Some(InstallPrefix::UsrLocal)
        );
        assert_eq!(
            prefix_from_exe_path(Path::new("/home/user/vpnd-manager")),
            None
        );
        assert_eq!(prefix_from_exe_path(Path::new("vpnd-manager")), None);
    }

    #[test]
    fn orders_prefixes_by_own_install_prefix() {
        assert_eq!(
            ordered_prefixes_for(Some(InstallPrefix::Usr)),
            [InstallPrefix::Usr, InstallPrefix::UsrLocal]
        );
        assert_eq!(
            ordered_prefixes_for(Some(InstallPrefix::UsrLocal)),
            [InstallPrefix::UsrLocal, InstallPrefix::Usr]
        );
        assert_eq!(
            ordered_prefixes_for(None),
            [InstallPrefix::UsrLocal, InstallPrefix::Usr]
        );
    }

    #[test]
    fn rejects_non_root_and_untrusted_paths() {
        let base = std::env::temp_dir().join(format!("vpnd-paths-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let fake_bin = base.join("vpnd-manager");
        fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perm = fs::metadata(&fake_bin).unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(&fake_bin, perm).unwrap();

        // User-owned directory / file must be rejected even if passed in allowed_bin_dirs.
        assert!(!is_trusted_executable_in_dirs(&fake_bin, &[&base]));
        assert!(!is_trusted_system_bin(&fake_bin));

        // Symlink inside `/tmp` pointing to `/usr/bin/env` (if present) must still be rejected.
        let link_bin = base.join("vpnd-picker");
        let _ = symlink("/usr/bin/true", &link_bin);
        assert!(!is_trusted_system_bin(&link_bin));

        // Path traversal / invalid names must return None.
        assert_eq!(
            resolve_existing_system_bin_with_prefix("../vpn-admin", Some(InstallPrefix::Usr)),
            None
        );
        assert_eq!(
            resolve_existing_system_bin_with_prefix("a/b", Some(InstallPrefix::Usr)),
            None
        );

        let _ = fs::remove_dir_all(&base);
    }
}
